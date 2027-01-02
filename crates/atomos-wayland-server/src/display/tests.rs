// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/test/destroy_object.rs`,
//! `src/test/destructors.rs`, `src/test/object_args.rs`,
//! `src/test/protocol_error.rs`, `src/test/server_created_objects.rs`,
//! `src/test/sync.rs`; each case written anew against this crate's interface.
//!
//! The display, as a client sees it over its socket: each request judged as
//! libwayland judges it, each failure ending that client alone at the turn
//! that read it, every queue bounded, and every new object made or refused.
//! Its client's end, the [`Peer`], drives the dispatch's tests too.

#![cfg(test)]

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::sockopt::set_socket_send_buffer_size;
use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use wayland_backend::protocol::{
    AllowNull, Argument, ArgumentType, Interface, Message, MessageDesc,
};

use super::Display;
use crate::bounds::{DESCRIPTORS, OUTGOING_BYTES, OUTGOING_DESCRIPTORS};
use crate::core::{
    IMPLEMENTATION, INVALID_METHOD, INVALID_OBJECT, NO_MEMORY, WL_REGISTRY_INTERFACE,
};
use crate::meter::{Handled, Handling, Meter, Part};
use crate::state::{ClientData, GlobalHandler, Handle, ObjectData, locked};
use crate::wire::{self, Framing};
use crate::{ClientId, DisconnectReason, GlobalId, InvalidId, Kept, ObjectId, Unsent};

/// The ids of each side the tests' displays keep for one client: more
/// than any test's client takes, but those that meet the bound, which make
/// a display of their own.
pub(crate) const IDS: usize = 4096;

/// `test_factory`'s requests.
const MAKE: u16 = 0;
const TAKE: u16 = 1;
const PAIR: u16 = 2;
const SAY: u16 = 3;
const NAME: u16 = 4;
const LATE: u16 = 5;
const CARRY: u16 = 6;
/// `test_factory`'s events.
const TOLD: u16 = 0;
const POINTED: u16 = 1;
const HANDED: u16 = 2;

/// A factory of things, whose requests take each kind of argument.
static TEST_FACTORY: Interface = Interface {
    name: "test_factory",
    version: 3,
    requests: &[
        MessageDesc {
            name: "make",
            signature: &[ArgumentType::NewId],
            since: 1,
            is_destructor: false,
            child_interface: Some(&TEST_THING),
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "take",
            signature: &[ArgumentType::Fd],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "pair",
            signature: &[ArgumentType::Uint, ArgumentType::Uint],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "say",
            signature: &[ArgumentType::Str(AllowNull::No)],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "name",
            signature: &[ArgumentType::Object(AllowNull::Yes)],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[&TEST_THING],
        },
        MessageDesc {
            name: "late",
            signature: &[],
            since: 3,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "carry",
            signature: &[ArgumentType::Array],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
    ],
    events: &[
        MessageDesc {
            name: "told",
            signature: &[ArgumentType::Array],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "pointed",
            signature: &[ArgumentType::Object(AllowNull::No)],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[&TEST_THING],
        },
        MessageDesc {
            name: "handed",
            signature: &[ArgumentType::Fd],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
    ],
    c_ptr: None,
};

/// What a factory makes.
static TEST_THING: Interface = Interface {
    name: "test_thing",
    version: 3,
    requests: &[MessageDesc {
        name: "destroy",
        signature: &[],
        since: 1,
        is_destructor: true,
        child_interface: None,
        arg_interfaces: &[],
    }],
    events: &[
        MessageDesc {
            name: "gone",
            signature: &[],
            since: 1,
            is_destructor: true,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "shown",
            signature: &[],
            since: 2,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
    ],
    c_ptr: None,
};

/// What a factory's handler does with a thing asked of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Making {
    /// Makes it.
    Make,
    /// Refuses it, with an error on its id.
    Refuse,
    /// Makes it and destroys it at once.
    MakeAndDestroy,
}

/// The display's state in these tests: what its handlers saw.
#[derive(Debug)]
struct Served {
    making: Making,
    seen: Vec<String>,
    destroyed: Vec<String>,
    /// The descriptors requests handed on, kept.
    kept: Vec<Kept<OwnedFd>>,
}

impl Served {
    const fn new(making: Making) -> Self {
        Self {
            making,
            seen: Vec::new(),
            destroyed: Vec::new(),
            kept: Vec::new(),
        }
    }
}

/// A factory's or a thing's handler.
struct Object;

impl ObjectData<Served> for Object {
    fn request(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut Served,
        _client: ClientId,
        message: Message<ObjectId, Kept<OwnedFd>>,
    ) {
        let Message {
            sender_id,
            opcode,
            args,
        } = message;
        data.seen.push(format!("{sender_id}.{opcode}"));
        let mut new = None;
        for argument in args {
            match argument {
                Argument::Array(bytes) => {
                    data.seen.push(String::from_utf8_lossy(&bytes).into_owned());
                }
                // Kept as the request handed it, for as long as the state
                // lives.
                Argument::Fd(descriptor) => data.kept.push(descriptor),
                Argument::NewId(thing) => new = Some(thing),
                _ => {}
            }
        }
        if !crate::protocol::same_interface(sender_id.interface(), &TEST_FACTORY) || opcode != MAKE
        {
            return;
        }
        let Some(thing) = new.as_ref() else {
            return;
        };
        match data.making {
            Making::Make => handle.initialise::<Served>(thing, self).expect("made"),
            Making::Refuse => handle.post_error(thing, 7, "refused"),
            Making::MakeAndDestroy => {
                handle.initialise::<Served>(thing, self).expect("made");
                handle.destroy_object::<Served>(thing).expect("destroyed");
            }
        }
    }

    fn destroyed(
        self: Arc<Self>,
        _handle: &Handle,
        data: &mut Served,
        _client: ClientId,
        object: ObjectId,
    ) {
        data.destroyed.push(object.to_string());
    }
}

/// The factory's global, seen by every client.
struct Factory;

impl GlobalHandler<Served> for Factory {
    fn can_view(&self, _client: ClientId, data: &Arc<dyn ClientData>, _global: GlobalId) -> bool {
        // A client of its own data is kept from it.
        data.downcast_ref::<Hidden>().is_none()
    }

    fn bind(
        self: Arc<Self>,
        handle: &Handle,
        _data: &mut Served,
        _client: ClientId,
        _global: GlobalId,
        object: ObjectId,
    ) {
        handle
            .initialise::<Served>(&object, Arc::new(Object))
            .expect("bound");
    }
}

/// A client's data that keeps the factory from it.
struct Hidden;

impl ClientData for Hidden {}

/// A client's data that records why it ended.
#[derive(Default)]
pub(crate) struct Ending(pub(crate) Mutex<Vec<DisconnectReason>>);

impl ClientData for Ending {
    fn disconnected(&self, _client: ClientId, reason: DisconnectReason) {
        locked(&self.0).push(reason);
    }
}

/// An event a peer read: its object, its opcode and its arguments' bytes.
pub(crate) type Event = (u32, u16, Vec<u8>);

/// The client's end of a connection.
pub(crate) struct Peer {
    socket: UnixStream,
    pub(crate) id: ClientId,
    pub(crate) ending: Arc<Ending>,
    read: Vec<u8>,
}

impl Peer {
    /// A client of `display`.
    pub(crate) fn new<D>(display: &Display<D>) -> Self {
        Self::recorded(display, None)
    }

    /// A client of `display` whose connection's socket holds no more than
    /// `bytes` it sent and the client did not read (`SO_SNDBUF`, which the
    /// kernel doubles and holds to its least).
    pub(crate) fn with_send_buffer<D>(display: &Display<D>, bytes: usize) -> Self {
        Self::recorded(display, Some(bytes))
    }

    /// A client of `display`, why it ends recorded, its connection's send
    /// buffer `send_buffer` where one is given.
    fn recorded<D>(display: &Display<D>, send_buffer: Option<usize>) -> Self {
        let ending = Arc::new(Ending::default());
        let data: Arc<dyn ClientData> = Arc::clone(&ending) as Arc<dyn ClientData>;
        Self::of(display, ending, data, send_buffer)
    }

    /// A client of `display` whose data is `data`, of which why it ends is
    /// not recorded.
    pub(crate) fn with_data<D>(display: &Display<D>, data: Arc<dyn ClientData>) -> Self {
        Self::of(display, Arc::new(Ending::default()), data, None)
    }

    /// A client of `display` whose data is `data`, why it ends recorded in
    /// `ending` where that is its data, its connection's send buffer
    /// `send_buffer` where one is given.
    fn of<D>(
        display: &Display<D>,
        ending: Arc<Ending>,
        data: Arc<dyn ClientData>,
        send_buffer: Option<usize>,
    ) -> Self {
        let (theirs, ours) = UnixStream::pair().expect("a socket pair");
        if let Some(bytes) = send_buffer {
            set_socket_send_buffer_size(&theirs, bytes).expect("the send buffer set");
        }
        let id = display
            .handle()
            .insert_client(theirs, data)
            .expect("inserted")
            .id();
        ours.set_nonblocking(true).expect("not waiting");
        Self {
            socket: ours,
            id,
            ending,
            read: Vec::new(),
        }
    }

    /// The bytes of a request on `sender` of `opcode` and `words`.
    pub(crate) fn request(sender: u32, opcode: u16, words: &[u32]) -> Vec<u8> {
        let length = u32::try_from(wire::HEADER + 4 * words.len()).expect("short");
        let mut bytes = sender.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&((length << 16) | u32::from(opcode)).to_ne_bytes());
        for word in words {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        bytes
    }

    /// The connection hung up: its socket shut both ways, then dropped. A
    /// drop alone ends nothing while a process spawned meanwhile -- by a
    /// test of this binary, in its own thread -- holds a copy of the
    /// descriptor until its exec; a shutdown ends the socket itself,
    /// whoever holds it.
    pub(crate) fn hang_up(self) {
        self.socket
            .shutdown(std::net::Shutdown::Both)
            .expect("shut");
    }

    /// `bytes` sent, with `descriptors` beside them.
    pub(crate) fn send_raw(&self, bytes: &[u8], descriptors: &[BorrowedFd<'_>]) {
        let sent = sendmsg(&self.socket, bytes, descriptors, SendFlags::NOSIGNAL).expect("sent");
        assert_eq!(sent, bytes.len());
    }

    /// A request on `sender` of `opcode` and `words` sent.
    pub(crate) fn send(&self, sender: u32, opcode: u16, words: &[u32]) {
        self.send_raw(&Self::request(sender, opcode, words), &[]);
    }

    /// The factory bound as `wl_registry` 2 and `test_factory` 3, at
    /// `version`.
    pub(crate) fn bind(&self, version: u32) {
        self.bind_named("test_factory", version);
    }

    /// The first global, of `interface`, bound as `wl_registry` 2 and
    /// object 3, at `version`.
    pub(crate) fn bind_named(&self, interface: &str, version: u32) {
        self.send(1, 1, &[2]);
        let mut words = vec![1];
        words.extend(string(interface));
        words.extend([version, 3]);
        self.send(2, 0, &words);
    }

    /// Every event sent and not yet read, read.
    pub(crate) fn events(&mut self) -> Vec<Event> {
        let mut buffer = [0_u8; 4096];
        loop {
            match self.socket.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => self.read.extend_from_slice(&buffer[..read]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("the socket failed: {}", atomos_error::said(&error)),
            }
        }
        let mut events = Vec::new();
        while let Framing::Whole(header) = wire::frame(&self.read) {
            let frame: Vec<u8> = self.read.drain(..header.length).collect();
            events.push((header.sender, header.opcode, frame[wire::HEADER..].to_vec()));
        }
        events
    }

    /// The `wl_display.error` among `events`: its object, its code and its
    /// message.
    pub(crate) fn error(events: &[Event]) -> Option<(u32, u32, String)> {
        let (_, _, bytes) = events
            .iter()
            .find(|(sender, opcode, _)| *sender == 1 && *opcode == 0)?;
        let signature = [
            ArgumentType::Object(AllowNull::No),
            ArgumentType::Uint,
            ArgumentType::Str(AllowNull::No),
        ];
        let mut frame = vec![0_u8; wire::HEADER];
        frame.extend_from_slice(bytes);
        let read = wire::arguments(&frame, &signature, || None::<OwnedFd>).ok()?;
        match &read[..] {
            [
                Argument::Object(object),
                Argument::Uint(code),
                Argument::Str(Some(text)),
            ] => Some((*object, *code, text.to_string_lossy().into_owned())),
            _ => None,
        }
    }

    /// Whether the socket reads its end now, without a wait.
    pub(crate) fn ended(&mut self) -> bool {
        let _events = self.events();
        let mut byte = [0_u8; 1];
        matches!(self.socket.read(&mut byte), Ok(0))
    }

    /// Whether the server closed the connection, waited for within
    /// [`Timeout::Answer`]: a process another test of this binary spawns
    /// holds a copy of the descriptor until its exec, and the end comes
    /// once that copy is gone too.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    pub(crate) fn ended_once_closed(&mut self) -> bool {
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            if self.ended() {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            let mut waited = [PollFd::new(
                &self.socket,
                PollFlags::IN | PollFlags::READ_HANG_UP,
            )];
            let _polled = poll(&mut waited, Some(&Timespec::from(left)));
        }
    }

    /// Why the client was ended, as its data was told.
    pub(crate) fn reasons(&self) -> Vec<String> {
        locked(&self.ending.0)
            .iter()
            .map(|reason| match reason {
                DisconnectReason::ConnectionClosed => "closed".to_owned(),
                DisconnectReason::Backlogged => "backlogged".to_owned(),
                DisconnectReason::ProtocolError(error) => format!("error {}", error.code),
            })
            .collect()
    }
}

/// `text` as the words of a string argument.
pub(crate) fn string(text: &str) -> Vec<u32> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    let mut words = vec![u32::try_from(bytes.len()).expect("short")];
    bytes.resize(bytes.len().div_ceil(4) * 4, 0);
    words.extend(
        bytes
            .chunks(4)
            .map(|chunk| u32::from_ne_bytes(chunk.try_into().expect("a word"))),
    );
    words
}

/// The clients of `display` whose sockets are readable now -- something
/// to read, hung up, or shut for reading as a client is ended -- in the
/// order of their slots: what a loop with each client's socket a source of
/// it names at a wait, looked at here without one.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn readable<D>(display: &Display<D>) -> Vec<ClientId> {
    let state = locked(&display.state);
    let served: Vec<_> = state.clients.iter().flatten().collect();
    let mut asked: Vec<PollFd<'_>> = served
        .iter()
        .map(|client| PollFd::new(client.connection.socket(), PollFlags::IN))
        .collect();
    let now = Timespec::from(std::time::Duration::ZERO);
    poll(&mut asked, Some(&now)).expect("looked at");
    served
        .iter()
        .zip(&asked)
        .filter(|(_, asked)| {
            asked
                .revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERROR)
        })
        .map(|(client, _)| client.id.clone())
        .collect()
}

/// The clients of `display` whose sockets are readable now dispatched with
/// `data` ([`Display::dispatch_clients`]), as a loop's wait names them:
/// how many requests were read.
pub(crate) fn dispatched<D>(display: &mut Display<D>, data: &mut D) -> usize {
    let ready = readable(display);
    display.dispatch_clients(data, &ready)
}

/// A display serving `making`, its factory a global of version 3.
fn display() -> Display<Served> {
    bounded(IDS)
}

/// A display as [`display`], keeping `ids` ids of each side for one
/// client.
fn bounded(ids: usize) -> Display<Served> {
    let display = Display::<Served>::new(ids);
    let _global = display.handle().backend_handle().create_global::<Served>(
        &TEST_FACTORY,
        3,
        Arc::new(Factory),
    );
    display
}

/// Verifies: R22.32. Technique: scenario. Oracle: specification.
#[test]
fn a_client_syncs_lists_the_globals_binds_one_and_makes_and_destroys_a_thing() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.send(1, 0, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    // wl_callback.done, then wl_display.delete_id of the callback.
    let events = peer.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, 2);
    assert_eq!(
        (events[1].0, events[1].1, &events[1].2[..]),
        (1, 1, &2_u32.to_ne_bytes()[..])
    );
    peer.send(1, 1, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let events = peer.events();
    assert_eq!(events.len(), 1);
    let (sender, opcode, global) = &events[0];
    assert_eq!((*sender, *opcode), (2, 0));
    let mut expected = vec![1_u32];
    expected.extend(string("test_factory"));
    expected.push(3);
    let words: Vec<u32> = global
        .chunks(4)
        .map(|chunk| u32::from_ne_bytes(chunk.try_into().expect("a word")))
        .collect();
    assert_eq!(words, expected);
    let mut words = vec![1];
    words.extend(string("test_factory"));
    words.extend([3, 3]);
    peer.send(2, 0, &words);
    peer.send(3, MAKE, &[4]);
    peer.send(3, LATE, &[]);
    peer.send(4, 0, &[]);
    assert_eq!(dispatched(&mut display, &mut served), 4);
    display.flush_clients().expect("flushed");
    assert_eq!(
        served.seen,
        [
            "test_factory@3[0].0",
            "test_factory@3[0].5",
            "test_thing@4[0].0"
        ]
    );
    assert_eq!(served.destroyed, ["test_thing@4[0]"]);
    let events = peer.events();
    assert_eq!(events, [(1, 1, 4_u32.to_ne_bytes().to_vec())]);
    // The id is free again.
    peer.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    assert_eq!(served.seen.len(), 4);
    assert_eq!(peer.reasons(), Vec::<String>::new());
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn a_thing_refused_ends_its_client_with_the_handler_s_error_and_another_goes_on() {
    let mut display = display();
    let mut served = Served::new(Making::Refuse);
    let mut refused = Peer::new(&display);
    let mut other = Peer::new(&display);
    refused.bind(3);
    refused.send(3, MAKE, &[4]);
    refused.send(3, PAIR, &[1, 2]);
    other.bind(3);
    other.send(3, PAIR, &[1, 2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let events = refused.events();
    assert_eq!(Peer::error(&events), Some((4, 7, "refused".to_owned())));
    assert!(refused.ended_once_closed());
    assert_eq!(refused.reasons(), ["error 7"]);
    // The request after the refused one was never handed on; the other
    // client's was.
    assert_eq!(served.seen, ["test_factory@3[0].0", "test_factory@3[1].2"]);
    assert!(Peer::error(&other.events()).is_none());
    other.send(3, PAIR, &[3, 4]);
    dispatched(&mut display, &mut served);
    assert_eq!(served.seen.len(), 3);
    // The refused client's factory was destroyed with it.
    assert_eq!(served.destroyed, ["test_factory@3[0]"]);
}

/// Each request libwayland refuses and atomos's own cases beside them: its
/// bytes, after the factory bound as object 3, the code it is refused with
/// and what the client is told.
fn refused_requests() -> Vec<(Vec<u8>, u32, &'static str)> {
    let mut too_long = Peer::request(3, PAIR, &[1, 2]);
    too_long[6..8].copy_from_slice(
        &u16::try_from(wire::LONGEST + 4)
            .expect("short")
            .to_ne_bytes(),
    );
    let unterminated = Peer::request(3, SAY, &[4, u32::from_ne_bytes(*b"abcd")]);
    // A request of no arguments in a frame of 9 bytes: a word and a byte
    // more than its header.
    let mut unaligned = Peer::request(3, LATE, &[0]);
    unaligned[6..8].copy_from_slice(&9_u16.to_ne_bytes());
    unaligned.truncate(9);
    // archreview-r132 R132-16's string: terminated, a NUL inside.
    let inner_nul = Peer::request(
        3,
        SAY,
        &[
            8,
            u32::from_ne_bytes(*b"ab\0c"),
            u32::from_ne_bytes(*b"def\0"),
        ],
    );
    vec![
        (
            Peer::request(9, 0, &[]),
            INVALID_OBJECT,
            "#9: no object of the client has this id",
        ),
        (
            Peer::request(3, 7, &[]),
            INVALID_METHOD,
            "test_factory#3: the interface has no request 7",
        ),
        (
            Peer::request(3, PAIR, &[1]),
            INVALID_METHOD,
            "test_factory#3.pair: the message ends before its header and arguments do",
        ),
        (
            Peer::request(3, TAKE, &[]),
            INVALID_METHOD,
            "test_factory#3.take: a descriptor it takes did not come",
        ),
        (
            unterminated,
            INVALID_METHOD,
            "test_factory#3.say: a string does not end in its NUL",
        ),
        (
            Peer::request(3, SAY, &[0]),
            INVALID_METHOD,
            "test_factory#3.say: a null where the protocol allows none",
        ),
        (
            too_long,
            INVALID_METHOD,
            "test_factory#3: the message is longer than the 4096 bytes the wire carries",
        ),
        (
            Peer::request(3, NAME, &[3]),
            INVALID_METHOD,
            "test_factory#3.name: object 3 is not of the argument's interface",
        ),
        (
            Peer::request(3, NAME, &[8]),
            INVALID_METHOD,
            "test_factory#3.name: object 8 is none of the client's",
        ),
        (
            Peer::request(3, MAKE, &[6]),
            INVALID_METHOD,
            "test_factory#3.make: new id 6 is not the client's to take",
        ),
        (
            Peer::request(3, MAKE, &[3]),
            INVALID_METHOD,
            "test_factory#3.make: new id 3 is not the client's to take",
        ),
        (
            Peer::request(1, 0, &[6]),
            INVALID_METHOD,
            "wl_display#1.sync: new id 6 is not the client's to take",
        ),
        (
            unaligned,
            INVALID_METHOD,
            "test_factory#3.late: the message's length is no whole number of words",
        ),
        (
            inner_nul,
            INVALID_METHOD,
            "test_factory#3.say: a string holds a NUL before its end",
        ),
    ]
}

/// Verifies: R22.32. Technique: decision-table. Oracle: libwayland
/// 1.23.1's `wl_client_connection_data` (`src/wayland-server.c:389-434`)
/// for each refusal's code and the object it is posted on, and the
/// client module's one form for its words: the request as far as it is
/// known, `interface#id.request`, and after a colon what was wrong.
/// Atomos's own cases beside libwayland's: a frame too long to read at
/// all, which libwayland waits for; one of no whole number of words, which
/// libwayland reads as the words it holds; and a string with a NUL before
/// its terminating one, which libwayland serves cut at that NUL.
#[test]
fn each_request_libwayland_refuses_ends_its_client_with_libwayland_s_code_and_what_was_wrong() {
    let file = File::open("/dev/null").expect("a descriptor");
    for (request, code, said) in refused_requests() {
        let mut display = display();
        let mut served = Served::new(Making::Make);
        let mut refused = Peer::new(&display);
        let mut other = Peer::new(&display);
        refused.bind(3);
        refused.send_raw(&request, &[]);
        other.bind(3);
        // A descriptor is there for no request: the other client's, which
        // its request takes.
        other.send_raw(&Peer::request(3, TAKE, &[]), &[file.as_fd()]);
        dispatched(&mut display, &mut served);
        let events = refused.events();
        assert_eq!(
            Peer::error(&events),
            Some((1, code, said.to_owned())),
            "{said}"
        );
        assert!(refused.ended_once_closed(), "{said}");
        assert!(Peer::error(&other.events()).is_none(), "{said}");
        assert!(
            served.seen.contains(&"test_factory@3[1].1".to_owned()),
            "{said}"
        );
        assert!(
            !served.seen.iter().any(|seen| seen.contains("[0]")),
            "{said}"
        );
    }
}

/// Verifies: R22.32. Technique: decision-table. Oracle: libwayland
/// 1.23.1's `registry_bind` (`src/wayland-server.c:991-1029`), each
/// refusal on the registry with `invalid_object` in its order, said in the
/// client module's one form, and its reading, which reserves the new id first (`src/connection.c:
/// 1001-1021`): an id the client may not take is `invalid_arguments` on the
/// display, whatever global it names. One departure: a global hidden from
/// the client is refused first, as a name no global has
/// (`a_global_hidden_from_a_client_is_refused_byte_for_byte_as_one_that_does_not_exist`).
#[test]
fn each_bind_libwayland_refuses_is_refused_on_the_registry_with_libwayland_s_code() {
    let bind = |name: u32, interface: &str, version: u32, id: u32| {
        let mut words = vec![name];
        words.extend(string(interface));
        words.extend([version, id]);
        Peer::request(2, 0, &words)
    };
    let cases: Vec<(Vec<u8>, bool, u32, u32, &str)> = vec![
        (
            bind(9, "test_factory", 1, 3),
            false,
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: there is no global 9",
        ),
        (
            bind(1, "test_thing", 1, 3),
            false,
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: global 1 is a test_factory",
        ),
        (
            bind(1, "test_factory", 0, 3),
            false,
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: no object is of version 0",
        ),
        (
            bind(1, "test_factory", 4, 3),
            false,
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: global 1 is of version 3, below 4",
        ),
        (
            bind(1, "test_factory", 1, 3),
            true,
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: there is no global 1",
        ),
        (
            bind(9, "test_factory", 1, 7),
            false,
            1,
            INVALID_METHOD,
            "wl_registry#2.bind: new id 7 is not the client's to take",
        ),
    ];
    for (request, hidden, object, code, said) in cases {
        let mut display = display();
        let mut served = Served::new(Making::Make);
        let mut refused = if hidden {
            Peer::with_data(&display, Arc::new(Hidden))
        } else {
            Peer::new(&display)
        };
        refused.send(1, 1, &[2]);
        refused.send_raw(&request, &[]);
        dispatched(&mut display, &mut served);
        assert_eq!(
            Peer::error(&refused.events()),
            Some((object, code, said.to_owned())),
            "{said}"
        );
        assert!(refused.ended_once_closed(), "{said}");
        assert_eq!(served.seen, Vec::<String>::new(), "{said}");
    }
}

/// Verifies: R22.32. Technique: equivalence. Oracle: relation.
///
/// A global hidden from a client is answered byte for byte as a name no
/// global has, over the right and a wrong interface and versions within,
/// above and at 0. This departs from libwayland 1.23.1's `registry_bind`,
/// which judges the interface and the version before whether the client may
/// see the global, and so would name a hidden global's interface and
/// version to a confined client that probes by a wrong one
/// (`registry::check_bind`).
#[test]
fn a_global_hidden_from_a_client_is_refused_byte_for_byte_as_one_that_does_not_exist() {
    let asked = [
        ("test_factory", 1),
        ("test_factory", 3),
        ("test_factory", 4),
        ("test_factory", 0),
        ("test_thing", 1),
        ("test_thing", 4),
        ("test_thing", 0),
    ];
    // What a client of `data` is answered, binding name 1 of `display`.
    let answered = |mut display: Display<Served>,
                    data: Option<Arc<dyn ClientData>>,
                    interface: &str,
                    version: u32| {
        let mut served = Served::new(Making::Make);
        let mut peer = match data {
            Some(data) => Peer::with_data(&display, data),
            None => Peer::new(&display),
        };
        peer.send(1, 1, &[2]);
        let mut words = vec![1];
        words.extend(string(interface));
        words.extend([version, 3]);
        peer.send(2, 0, &words);
        dispatched(&mut display, &mut served);
        let events = peer.events();
        assert!(peer.ended_once_closed(), "{interface} {version}");
        assert_eq!(served.seen, Vec::<String>::new(), "{interface} {version}");
        events
    };
    for (interface, version) in asked {
        let hidden = answered(display(), Some(Arc::new(Hidden)), interface, version);
        let absent = answered(Display::<Served>::new(IDS), None, interface, version);
        assert_eq!(hidden, absent, "{interface} {version}");
        assert_eq!(
            Peer::error(&hidden),
            Some((
                2,
                INVALID_OBJECT,
                "wl_registry#2.bind: there is no global 1".to_owned()
            )),
            "{interface} {version}"
        );
    }
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification.
#[test]
fn a_request_newer_than_its_object_s_version_and_a_bind_past_the_global_s_are_refused() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut old = Peer::new(&display);
    old.bind(2);
    old.send(3, LATE, &[]);
    let mut past = Peer::new(&display);
    past.bind(4);
    let mut misnamed = Peer::new(&display);
    misnamed.send(1, 1, &[2]);
    let mut words = vec![1];
    words.extend(string("test_thing"));
    words.extend([1, 3]);
    misnamed.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    assert_eq!(
        Peer::error(&old.events()),
        Some((
            1,
            INVALID_METHOD,
            "test_factory#3.late: the request is of version 3, the object of version 2".to_owned()
        ))
    );
    assert_eq!(
        Peer::error(&past.events()),
        Some((
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: global 1 is of version 3, below 4".to_owned()
        ))
    );
    assert_eq!(
        Peer::error(&misnamed.events()),
        Some((
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: global 1 is a test_factory".to_owned()
        ))
    );
}

/// The registry's announcement of the global `name`, of `interface` at
/// `version`: its event's arguments' bytes.
fn announced(name: u32, interface: &str, version: u32) -> Vec<u8> {
    let mut words = vec![name];
    words.extend(string(interface));
    words.push(version);
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

/// Verifies: R22.32. Technique: partition. Oracle: wayland-tests'
/// `globals::multi_versions` (globals of one interface at several
/// versions, each told with its own and bound up to it alone) and
/// libwayland 1.23.1's `registry_bind` (`src/wayland-server.c:1020-1025`).
#[test]
fn globals_of_one_interface_at_several_versions_are_each_told_and_bound_by_their_own() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let handle = display.handle().backend_handle();
    for version in [1, 2] {
        let _global = handle.create_global::<Served>(&TEST_FACTORY, version, Arc::new(Factory));
    }
    let mut peer = Peer::new(&display);
    peer.send(1, 1, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert_eq!(
        peer.events(),
        [
            (2, 0, announced(1, "test_factory", 3)),
            (2, 0, announced(2, "test_factory", 1)),
            (2, 0, announced(3, "test_factory", 2)),
        ]
    );
    // Each bound at its own version, as objects 3 to 5.
    for (name, version, id) in [(1, 3, 3), (2, 1, 4), (3, 2, 5)] {
        let mut words = vec![name];
        words.extend(string("test_factory"));
        words.extend([version, id]);
        peer.send(2, 0, &words);
    }
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert!(Peer::error(&peer.events()).is_none());
    // One past its own, though another global of the interface has it.
    let mut words = vec![2];
    words.extend(string("test_factory"));
    words.extend([2, 6]);
    peer.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: global 2 is of version 1, below 2".to_owned()
        ))
    );
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification (the
/// registry module's rule; wayland-tests' `globals::
/// wrong_version_create_global` panics instead, which a library of
/// atomos's never does, §6): a global made above its interface's version
/// is told and bound at the version it was made with, and a request its
/// table lacks is `invalid_method`, as any.
#[test]
fn a_global_made_above_its_interface_s_version_is_bound_as_made_and_its_table_holds() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let handle = display.handle().backend_handle();
    let _global = handle.create_global::<Served>(&TEST_FACTORY, 4, Arc::new(Factory));
    let mut peer = Peer::new(&display);
    peer.send(1, 1, &[2]);
    let mut words = vec![2];
    words.extend(string("test_factory"));
    words.extend([4, 3]);
    peer.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert_eq!(
        peer.events(),
        [
            (2, 0, announced(1, "test_factory", 3)),
            (2, 0, announced(2, "test_factory", 4)),
        ]
    );
    let opcode = u16::try_from(TEST_FACTORY.requests.len()).expect("few requests");
    peer.send(3, opcode, &[]);
    dispatched(&mut display, &mut served);
    let (object, code, _) = Peer::error(&peer.events()).expect("refused");
    assert_eq!((object, code), (1, INVALID_METHOD));
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification
/// (a descriptor counts against its client from the moment it comes until
/// it is closed: a request hands its handler the very count it came with,
/// and nothing a handler does counts it again or lets it go uncounted).
#[test]
fn a_descriptor_a_handler_keeps_stays_counted_and_the_bound_holds_across_its_keeping() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut keeper = Peer::new(&display);
    let ledger = display.handle().backend_handle().descriptors();
    let file = File::open("/dev/null").expect("a descriptor");
    keeper.bind(3);
    keeper.send_raw(&Peer::request(3, TAKE, &[]), &[file.as_fd()]);
    dispatched(&mut display, &mut served);
    // Kept by the handler: still its client's.
    assert_eq!(served.kept.len(), 1);
    assert_eq!(ledger.held(&keeper.id), 1);
    // The rest of the bound, sent beside requests that take none, and one
    // past it: the client is ended at the bound, its kept one in it.
    let left: Vec<BorrowedFd<'_>> = (1..DESCRIPTORS).map(|_| file.as_fd()).collect();
    for batch in left.chunks(28) {
        keeper.send_raw(&Peer::request(3, PAIR, &[1, 2]), batch);
    }
    // The kernel hands one sending a read: a dispatch each.
    for _ in 0..left.len().div_ceil(28) {
        dispatched(&mut display, &mut served);
    }
    assert_eq!(readable(&display), []);
    assert!(Peer::error(&keeper.events()).is_none());
    assert_eq!(ledger.held(&keeper.id), DESCRIPTORS);
    keeper.send_raw(&Peer::request(3, PAIR, &[1, 2]), &[file.as_fd()]);
    let _ = dispatched(&mut display, &mut served);
    assert_eq!(
        Peer::error(&keeper.events()).map(|(_, code, _)| code),
        Some(NO_MEMORY)
    );
    display.clean_up(&mut served, &());
    // What the handler keeps is counted until it lets it go.
    assert_eq!(ledger.held(&keeper.id), 1);
    served.kept.clear();
    assert_eq!(ledger.held(&keeper.id), 0);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn descriptors_sent_beside_no_request_past_the_bound_end_that_client_alone() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut stray = Peer::new(&display);
    let other = Peer::new(&display);
    let file = File::open("/dev/null").expect("a descriptor");
    let batch: Vec<BorrowedFd<'_>> = (0..28).map(|_| file.as_fd()).collect();
    // Each sync carries 28 descriptors no request takes: the bound is
    // reached in the tenth.
    let batches = DESCRIPTORS / 28 + 1;
    for _ in 0..batches {
        stray.send_raw(&Peer::request(1, 0, &[2]), &batch);
        dispatched(&mut display, &mut served);
        display.flush_clients().expect("flushed");
        let held = display.handle().descriptors().held(&stray.id);
        assert!(held <= DESCRIPTORS);
    }
    let events = stray.events();
    assert_eq!(
        Peer::error(&events),
        Some((
            1,
            NO_MEMORY,
            format!("wl_display#1: {}", crate::bounds::EXHAUSTED)
        ))
    );
    assert!(stray.ended_once_closed());
    // Every descriptor it held is closed with it.
    assert_eq!(display.handle().descriptors().held(&stray.id), 0);
    other.bind(3);
    other.send_raw(&Peer::request(3, TAKE, &[]), &[file.as_fd()]);
    dispatched(&mut display, &mut served);
    assert_eq!(served.seen, ["test_factory@3[1].1"]);
    // Its one descriptor, kept by the handler, is its own count alone.
    assert_eq!(display.handle().descriptors().held(&other.id), 1);
    served.kept.clear();
    assert_eq!(display.handle().descriptors().held(&other.id), 0);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_client_that_reads_nothing_is_ended_past_the_outgoing_bound_and_one_that_reads_late_gets_all() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut late = Peer::new(&display);
    let mut deaf = Peer::new(&display);
    for peer in [&late, &deaf] {
        peer.bind(3);
    }
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _late = late.events();
    let _deaf = deaf.events();
    let handle = display.handle().backend_handle();
    let factory = |peer: &Peer| {
        handle
            .object_for_protocol_id(&peer.id, &TEST_FACTORY, 3)
            .expect("the factory")
    };
    let told = |object: ObjectId, bytes: usize| Message {
        sender_id: object,
        opcode: TOLD,
        args: [Argument::Array(Box::new(vec![7_u8; bytes]))]
            .into_iter()
            .collect(),
    };
    // 64 KiB to the client that reads late: more than its socket takes,
    // within the bound.
    let burst = 64 * 1024;
    for _ in 0..burst / 1024 {
        handle
            .send_event(told(factory(&late), 1024 - 12))
            .expect("sent");
    }
    display.flush_clients().expect("flushed");
    let mut read = 0;
    while read < burst {
        let events = late.events();
        assert!(events.iter().all(|(sender, opcode, bytes)| *sender == 3
            && *opcode == TOLD
            && bytes.len() == 1024 - 8));
        read += events.len() * 1024;
        display.flush_clients().expect("flushed");
    }
    assert_eq!(read, burst);
    assert_eq!(late.reasons(), Vec::<String>::new());
    // Past the bound to the one that reads nothing.
    let deaf_factory = factory(&deaf);
    let mut sent = 0;
    while handle
        .send_event(told(deaf_factory.clone(), 4096 - 12))
        .is_ok()
        && deaf.reasons().is_empty()
    {
        sent += 4096;
        assert!(sent <= OUTGOING_BYTES + 16 * 1024 * 1024);
    }
    assert!(sent > OUTGOING_BYTES);
    assert_eq!(deaf.reasons(), ["backlogged"]);
    assert!(handle.unsent(&deaf.id) > OUTGOING_BYTES);
    display.clean_up(&mut served, &());
    assert_eq!(handle.unsent(&deaf.id), 0);
    // It reads its end once the clean-up closed its connection.
    assert!(deaf.ended_once_closed());
}

/// Verifies: R22.33. Technique: partition. Oracle: specification -- the
/// descriptors of the server's own queued for a client are counted until
/// its socket takes them, as its bytes are, and a client the display does
/// not serve holds none.
#[test]
fn descriptors_queued_for_a_client_are_counted_until_its_socket_takes_them() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    display.dispatch_clients(&mut served).expect("dispatched");
    display.flush_clients().expect("flushed");
    let _bound = peer.events();
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&peer.id, &TEST_FACTORY, 3)
        .expect("the factory");
    let file = File::open("/dev/null").expect("a descriptor");
    for _ in 0..3 {
        handle
            .send_event(Message {
                sender_id: factory.clone(),
                opcode: HANDED,
                args: [Argument::Fd(file.as_fd())].into_iter().collect(),
            })
            .expect("sent");
    }
    assert_eq!(handle.unsent_descriptors(&peer.id), 3);
    assert!(handle.unsent(&peer.id) > 0);
    display.flush_clients().expect("flushed");
    assert_eq!(handle.unsent_descriptors(&peer.id), 0);
    assert_eq!(handle.unsent(&peer.id), 0);
    assert_eq!(peer.events().len(), 3);
    let id = peer.id.clone();
    peer.hang_up();
    display.dispatch_clients(&mut served).expect("dispatched");
    assert!(handle.get_client_data(&id).is_err());
    assert_eq!(handle.unsent_descriptors(&id), 0);
}

/// Verifies: R22.33. Technique: boundary, error guessing. Oracle:
/// specification -- a client that hung up is told past the bound before
/// its own dispatch reads its end: its socket fails as the queue is sent,
/// and it is ended as closed, not as one that read too little.
#[test]
fn a_client_that_hung_up_and_is_told_past_the_outgoing_bound_is_ended_as_closed() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let gone = Peer::new(&display);
    gone.bind(3);
    dispatched(&mut display, &mut served);
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&gone.id, &TEST_FACTORY, 3)
        .expect("the factory");
    let id = gone.id.clone();
    let ending = Arc::clone(&gone.ending);
    gone.hang_up();
    let told = Message {
        sender_id: factory,
        opcode: TOLD,
        args: [Argument::Array(Box::new(vec![7_u8; 4096 - 12]))]
            .into_iter()
            .collect(),
    };
    let mut sent = 0;
    while handle.send_event(told.clone()).is_ok() && locked(&ending.0).is_empty() {
        sent += 4096;
        assert!(sent <= OUTGOING_BYTES + 16 * 1024 * 1024);
    }
    // Ended as its queue came past the bound, and not before.
    assert!(handle.unsent(&id) > OUTGOING_BYTES);
    assert!(matches!(
        &locked(&ending.0)[..],
        [DisconnectReason::ConnectionClosed]
    ));
    display.clean_up(&mut served, &());
    assert_eq!(served.destroyed, ["test_factory@3[0]"]);
    assert!(handle.get_client_data(&id).is_err());
}

/// Verifies: R22.32. Technique: state-transition. Oracle: specification.
#[test]
fn a_client_that_hangs_up_has_its_objects_destroyed_at_the_next_clean_up() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let peer = Peer::new(&display);
    peer.bind(3);
    peer.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    let id = peer.id.clone();
    let ending = Arc::clone(&peer.ending);
    peer.hang_up();
    assert_eq!(readable(&display), std::slice::from_ref(&id));
    dispatched(&mut display, &mut served);
    assert!(matches!(
        &locked(&ending.0)[..],
        [DisconnectReason::ConnectionClosed]
    ));
    let mut destroyed = served.destroyed.clone();
    destroyed.sort();
    assert_eq!(destroyed, ["test_factory@3[0]", "test_thing@4[0]"]);
    assert_eq!(readable(&display), []);
    assert!(
        display
            .handle()
            .backend_handle()
            .get_client_data(&id)
            .is_err()
    );
    // Its slot is the next client's, as another client.
    let next = Peer::new(&display);
    assert_eq!(next.id.index, id.index);
    assert_ne!(next.id, id);
}

/// Verifies: R22.32. Technique: state-transition. Oracle: specification
/// (atomos-wayland's clients: no client's dispatch runs the destructors of
/// another client ended meanwhile).
#[test]
fn a_client_s_dispatch_runs_no_destructor_of_another_ended_meanwhile() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let peer = Peer::new(&display);
    let other = Peer::new(&display);
    for client in [&peer, &other] {
        client.bind(3);
        client.send(3, MAKE, &[4]);
    }
    dispatched(&mut display, &mut served);
    display
        .handle()
        .backend_handle()
        .kill_client(&other.id, DisconnectReason::ConnectionClosed);
    peer.send(3, MAKE, &[5]);
    display
        .dispatch_client(&mut served, &peer.id, &())
        .expect("dispatched");
    assert!(served.destroyed.is_empty(), "{:?}", served.destroyed);
    display.clean_up(&mut served, &());
    let mut destroyed = served.destroyed.clone();
    destroyed.sort();
    assert_eq!(destroyed, ["test_factory@3[1]", "test_thing@4[1]"]);
}

/// Verifies: R22.32. Technique: state-transition -- a client ended, then
/// cleaned up. Oracle: reference (libwayland's `wl_client_destroy`
/// destroys a client's resources before it closes its connection, and
/// wayland-backend 0.3.17's `kill` shuts nothing): the client reads its
/// end only once its objects are destroyed, so that a client that waits
/// for its end finds nothing of it left -- as the compositor's test of a
/// crashed client waits (`retained.rs`), whose descriptors a shutdown at
/// the end itself left open after it, every run of five.
#[test]
fn a_client_ended_reads_its_end_only_once_its_objects_are_destroyed() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    peer.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    display
        .handle()
        .backend_handle()
        .kill_client(&peer.id, DisconnectReason::ConnectionClosed);
    // Ended, its objects not yet destroyed: its connection is open still,
    // and its socket readable -- what watches it is woken for its
    // clean-up.
    assert!(served.destroyed.is_empty(), "{:?}", served.destroyed);
    assert!(!peer.ended());
    assert_eq!(readable(&display), [peer.id.clone()]);
    display.clean_up(&mut served, &());
    let mut destroyed = served.destroyed.clone();
    destroyed.sort();
    assert_eq!(destroyed, ["test_factory@3[0]", "test_thing@4[0]"]);
    assert!(peer.ended_once_closed());
}

/// A meter that records each handler it runs: its interface, what it
/// handles, its part, and whether it was of the client `of`.
struct Recording {
    of: ClientId,
    runs: Mutex<Vec<(&'static str, Handling, Part, bool)>>,
}

impl Meter for Recording {
    fn run<R>(&self, what: &Handled<'_>, handler: impl FnOnce() -> R) -> R {
        locked(&self.runs).push((
            what.interface.name,
            what.handling,
            what.part,
            *what.client == self.of,
        ));
        handler()
    }
}

impl Recording {
    /// What was recorded since the last take.
    fn take(&self) -> Vec<(&'static str, Handling, Part, bool)> {
        std::mem::take(&mut *locked(&self.runs))
    }
}

/// Verifies: R22.32. Technique: partition. Oracle: specification
/// (atomos-wayland's account: every handler a dispatch runs is charged,
/// the requests that make objects among them).
#[test]
fn every_handler_is_run_by_the_meter_in_its_part() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let peer = Peer::new(&display);
    let meter = Recording {
        of: peer.id.clone(),
        runs: Mutex::new(Vec::new()),
    };
    // A bind, a request that makes a thing, and a destructor request: the
    // destruction it ends in is of the requests' part.
    peer.bind(3);
    peer.send(3, MAKE, &[4]);
    peer.send(4, 0, &[]);
    assert_eq!(
        display
            .dispatch_client(&mut served, &peer.id, &meter)
            .expect("dispatched"),
        4
    );
    // `wl_display.get_registry` first, which the server answers itself:
    // handed to the meter once answered, as a request of `wl_display`.
    assert_eq!(
        meter.take(),
        [
            ("wl_display", Handling::Request(1), Part::Requests, true),
            ("test_factory", Handling::Bind, Part::Requests, true),
            (
                "test_factory",
                Handling::Request(MAKE),
                Part::Requests,
                true
            ),
            ("test_thing", Handling::Request(0), Part::Requests, true),
            ("test_thing", Handling::Destruction, Part::Requests, true),
        ]
    );
    // A thing its handler destroys at once is destroyed in the clean-up.
    served.making = Making::MakeAndDestroy;
    peer.send(3, MAKE, &[5]);
    display
        .dispatch_client(&mut served, &peer.id, &meter)
        .expect("dispatched");
    assert_eq!(
        meter.take(),
        [
            (
                "test_factory",
                Handling::Request(MAKE),
                Part::Requests,
                true
            ),
            ("test_thing", Handling::Destruction, Part::CleanUp, true),
        ]
    );
    // The objects of a client gone are destroyed in its dispatch's clean-up.
    let id = peer.id.clone();
    peer.hang_up();
    assert!(display.dispatch_client(&mut served, &id, &meter).is_err());
    assert_eq!(
        meter.take(),
        [("test_factory", Handling::Destruction, Part::CleanUp, true)]
    );
    // Nothing is left for a clean-up on its own.
    display.clean_up(&mut served, &meter);
    assert_eq!(meter.take(), []);
    // A `wl_display.sync`, answered by the server, is handed on as one.
    let other = Peer::new(&display);
    let meter = Recording {
        of: other.id.clone(),
        runs: Mutex::new(Vec::new()),
    };
    other.send(1, 0, &[2]);
    display
        .dispatch_client(&mut served, &other.id, &meter)
        .expect("dispatched");
    assert_eq!(
        meter.take(),
        [("wl_display", Handling::Request(0), Part::Requests, true)]
    );
    assert_eq!(
        served.seen,
        [
            "test_factory@3[0].0",
            "test_thing@4[0].0",
            "test_factory@3[0].0"
        ]
    );
}

/// Verifies: R22.32. Technique: state-transition. Oracle: specification.
#[test]
fn a_global_disabled_is_told_removed_and_bound_until_removed_and_one_hidden_is_never_told() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    let (theirs, mut hidden) = UnixStream::pair().expect("a socket pair");
    let _hidden = display
        .handle()
        .insert_client(theirs, Arc::new(Hidden))
        .expect("inserted");
    hidden.write_all(&Peer::request(1, 1, &[2])).expect("sent");
    peer.send(1, 1, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert_eq!(peer.events().len(), 1);
    hidden.set_nonblocking(true).expect("not waiting");
    let mut nothing = [0_u8; 64];
    assert!(hidden.read(&mut nothing).is_err());
    let handle = display.handle();
    let second = handle
        .backend_handle()
        .create_global::<Served>(&TEST_THING, 1, Arc::new(Factory));
    display.flush_clients().expect("flushed");
    let events = peer.events();
    assert_eq!(events.len(), 1);
    assert_eq!(&events[0].2[..4], &2_u32.to_ne_bytes());
    handle.disable_global(&second);
    handle.disable_global(&second);
    display.flush_clients().expect("flushed");
    assert_eq!(peer.events(), [(2, 1, 2_u32.to_ne_bytes().to_vec())]);
    // Kept from the hidden client, it is not named to it as it goes either.
    assert!(hidden.read(&mut nothing).is_err());
    let info = handle.backend_handle().global_info(&second).expect("there");
    assert!(info.disabled);
    // Bound late, by a client that had not read of it: made.
    let mut words = vec![2];
    words.extend(string("test_thing"));
    words.extend([1, 3]);
    peer.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    assert!(Peer::error(&peer.events()).is_none());
    assert_eq!(peer.reasons(), Vec::<String>::new());
    handle.remove_global(&second);
    assert!(handle.backend_handle().global_info(&second).is_err());
    // Removed, it is no global to bind.
    let mut words = vec![2];
    words.extend(string("test_thing"));
    words.extend([1, 4]);
    peer.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: there is no global 2".to_owned()
        ))
    );
    // The next global takes a name of its own, never the removed one's.
    let third = handle
        .backend_handle()
        .create_global::<Served>(&TEST_THING, 1, Arc::new(Factory));
    assert_ne!(third, second);
    assert_eq!(third.name, 3);
    assert!(handle.backend_handle().global_info(&second).is_err());
    assert!(handle.backend_handle().global_info(&third).is_ok());
}

/// Verifies: R22.32. Technique: state transition -- a global made,
/// removed, another of its interface made after it. Oracle: libwayland
/// 1.23.1's `wl_global_create`, whose name is `display->id++`, never
/// another global's while the display lives (archreview-r129 R129-5 (1):
/// wayland-backend 0.3.17 gave the first free slot, and a client that bound
/// the name of an output gone was bound to the output that took it).
#[test]
fn a_name_a_removed_global_had_binds_nothing_though_another_of_its_interface_came_since() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let handle = display.handle().backend_handle();
    let mut names = Vec::new();
    let mut gone = Vec::new();
    // Made and removed, again and again: no name is given twice.
    for _ in 0..4 {
        let global = handle.create_global::<Served>(&TEST_THING, 1, Arc::new(Factory));
        names.push(global.name);
        gone.push(global.clone());
        handle.remove_global(&global);
    }
    assert_eq!(names, [2, 3, 4, 5]);
    let kept = handle.create_global::<Served>(&TEST_THING, 1, Arc::new(Factory));
    assert_eq!(kept.name, 6);
    assert!(gone.iter().all(|id| handle.global_info(id).is_err()));
    // A client told of the first, binding its name late: refused as a name
    // no global has, though a global of its interface stands.
    let mut late = Peer::new(&display);
    late.send(1, 1, &[2]);
    let mut words = vec![2];
    words.extend(string("test_thing"));
    words.extend([1, 3]);
    late.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    assert_eq!(
        Peer::error(&late.events()),
        Some((
            2,
            INVALID_OBJECT,
            "wl_registry#2.bind: there is no global 2".to_owned()
        ))
    );
    assert_eq!(served.seen, Vec::<String>::new());
    // Its own name binds it.
    let mut bound = Peer::new(&display);
    bound.send(1, 1, &[2]);
    let mut words = vec![6];
    words.extend(string("test_thing"));
    words.extend([1, 3]);
    bound.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    assert!(Peer::error(&bound.events()).is_none());
    assert_eq!(bound.reasons(), Vec::<String>::new());
}

/// Verifies: R22.32. Technique: boundary -- an event of version 2 on
/// objects of versions 1 and 2. Oracle: specification (wayland.xml: an
/// event is sent only to an object of its `since` or later, which a client
/// of an older version cannot parse; the porting record's F-9).
/// wayland-backend 0.3.17 refused such an event by a panic under its lock;
/// here it is refused with its own error, and nothing is sent
/// (archreview-r108 R108-12), read as the handle reads it before its
/// assertion; an event of no opcode of the interface is refused as one
/// invalid.
#[test]
fn an_event_newer_than_its_object_s_version_is_refused_and_one_of_it_is_sent() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut old = Peer::new(&display);
    let mut new = Peer::new(&display);
    old.bind(1);
    new.bind(2);
    old.send(3, MAKE, &[4]);
    new.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _made = (old.events(), new.events());
    let handle = display.handle().backend_handle();
    let shown = |peer: &Peer| Message {
        sender_id: handle
            .object_for_protocol_id(&peer.id, &TEST_THING, 4)
            .expect("its thing"),
        opcode: 1,
        args: [].into_iter().collect(),
    };
    let refused = handle.offer_event(shown(&old));
    assert_eq!(
        refused,
        Err(Unsent::Newer {
            interface: "test_thing",
            id: 4,
            event: "shown",
            since: 2,
            version: 1,
        })
    );
    assert_eq!(
        refused.map_err(|unsent| unsent.to_string()),
        Err("test_thing#4.shown: the event is of version 2, the object of version 1".to_owned())
    );
    let none = Message {
        opcode: 9,
        ..shown(&new)
    };
    let invalid = handle.send_event(none);
    assert_eq!(invalid, Err(Unsent::Invalid));
    assert_eq!(
        invalid.map_err(|unsent| unsent.to_string()),
        Err(
            "the object is gone, or the event or its arguments are not of its interface".to_owned()
        )
    );
    handle.send_event(shown(&new)).expect("sent");
    display.flush_clients().expect("flushed");
    assert_eq!(old.events(), []);
    assert_eq!(new.events(), [(4, 1, Vec::new())]);
    // Refused, the old client is served on.
    assert_eq!(old.reasons(), Vec::<String>::new());
    old.send(3, PAIR, &[1, 2]);
    dispatched(&mut display, &mut served);
    assert!(Peer::error(&old.events()).is_none());
}

/// Verifies: R22.32. Technique: partition -- each kind of event refused.
/// Oracle: specification (the generated code's `send_event` answers
/// wayland-server's `InvalidId`, whatever kept the event from being sent):
/// both reach it as that, and an id that names nothing reaches the handle
/// as an invalid event.
#[test]
fn an_event_refused_for_either_cause_reaches_the_generated_code_as_an_invalid_id() {
    let newer = Unsent::Newer {
        interface: "test_thing",
        id: 4,
        event: "shown",
        since: 2,
        version: 1,
    };
    assert_eq!(InvalidId::from(newer), InvalidId);
    assert_eq!(InvalidId::from(Unsent::Invalid), InvalidId);
    assert_eq!(Unsent::from(InvalidId), Unsent::Invalid);
}

/// Verifies: R22.32. Technique: error guessing -- a handler that sends an
/// event newer than its object. Oracle: the independent review of block
/// wlfindings (a handler's omission is never silent in a test build): the
/// handle stops the test build at it, saying the event and the versions,
/// and the display, its lock let go before, serves on.
#[cfg(debug_assertions)]
#[test]
fn a_handler_s_event_newer_than_its_object_stops_a_test_build_and_the_display_serves_on() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut old = Peer::new(&display);
    old.bind(1);
    old.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _made = old.events();
    let handle = display.handle().backend_handle();
    let thing = handle
        .object_for_protocol_id(&old.id, &TEST_THING, 4)
        .expect("its thing");
    let event = |opcode| Message {
        sender_id: thing.clone(),
        opcode,
        args: [].into_iter().collect(),
    };
    let stopped =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle.send_event(event(1))));
    let said = stopped.expect_err("a test build stops at it");
    assert_eq!(
        said.downcast_ref::<String>().map(String::as_str),
        Some("test_thing#4.shown: the event is of version 2, the object of version 1")
    );
    // The lock was let go before: the handle and the display serve on.
    handle
        .send_event(event(0))
        .expect("an event of the object's version sent");
    display.flush_clients().expect("flushed");
    assert!(old.events().contains(&(4, 0, Vec::new())));
}

/// Verifies: R22.32. Technique: partition -- a client ended for a protocol
/// error on an object it holds, on one it does not, and for a hang-up.
/// Oracle: desktop-quality stability §6.2 (a client the compositor kills
/// is told `wl_display.error`, which wayland-backend 0.3.17's
/// `kill_client` never sent) and wayland.xml (`wl_display.error` names the
/// object).
#[test]
fn a_client_killed_for_a_protocol_error_is_told_it_and_one_killed_as_closed_is_not() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut on_factory = Peer::new(&display);
    let mut on_nothing = Peer::new(&display);
    let mut closed = Peer::new(&display);
    for peer in [&on_factory, &on_nothing, &closed] {
        peer.bind(3);
    }
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _bound = (on_factory.events(), on_nothing.events(), closed.events());
    let handle = display.handle().backend_handle();
    let error = |object_id| {
        DisconnectReason::ProtocolError(crate::protocol::ProtocolError {
            code: IMPLEMENTATION,
            object_id,
            object_interface: "test_factory".to_owned(),
            message: "the compositor ended it".to_owned(),
        })
    };
    handle.kill_client(&on_factory.id, error(3));
    handle.kill_client(&on_nothing.id, error(9));
    handle.kill_client(&closed.id, DisconnectReason::ConnectionClosed);
    assert_eq!(
        Peer::error(&on_factory.events()),
        Some((3, IMPLEMENTATION, "the compositor ended it".to_owned()))
    );
    assert_eq!(
        Peer::error(&on_nothing.events()),
        Some((1, IMPLEMENTATION, "the compositor ended it".to_owned()))
    );
    assert_eq!(closed.events(), []);
    assert_eq!(on_factory.reasons(), ["error 3"]);
    assert_eq!(on_nothing.reasons(), ["error 3"]);
    assert_eq!(closed.reasons(), ["closed"]);
    display.clean_up(&mut served, &());
    for peer in [&mut on_factory, &mut on_nothing, &mut closed] {
        assert!(peer.ended_once_closed());
    }
}

/// A client's data whose socket the compositor shut, as a dispatch's
/// deadline shuts it.
struct Shut;

impl ClientData for Shut {
    fn shut_with(&self) -> Option<(u32, &'static str)> {
        Some((NO_MEMORY, "kept the compositor too long"))
    }
}

/// Verifies: R22.32. Technique: partition -- the end of a socket the
/// compositor shut for reading, and of one whose client hung up. Oracle:
/// desktop-quality stability §6.2 (a client the compositor ends is told
/// `wl_display.error`) and `ClientData::shut_with`'s contract.
#[test]
fn a_client_whose_socket_the_compositor_shut_is_told_why_as_its_end_is_read() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut shut = Peer::with_data(&display, Arc::new(Shut));
    let hung_up = Peer::new(&display);
    let ending = Arc::clone(&hung_up.ending);
    shut.bind(3);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _bound = shut.events();
    // Shut for reading on the server's side, as the deadline shuts its
    // duplicate: the next read is the end.
    {
        let state = locked(&display.state);
        let client = state.client(&shut.id).expect("served");
        client
            .connection
            .socket()
            .shutdown(std::net::Shutdown::Read)
            .expect("shut");
    }
    hung_up.hang_up();
    dispatched(&mut display, &mut served);
    assert_eq!(
        Peer::error(&shut.events()),
        Some((1, NO_MEMORY, "kept the compositor too long".to_owned()))
    );
    assert!(shut.ended_once_closed());
    assert!(matches!(
        locked(&ending.0).as_slice(),
        [DisconnectReason::ConnectionClosed]
    ));
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn an_event_the_object_s_interface_does_not_have_is_refused_and_nothing_is_sent() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    let other = Peer::new(&display);
    peer.bind(3);
    other.bind(3);
    peer.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _events = peer.events();
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&peer.id, &TEST_FACTORY, 3)
        .expect("there");
    let thing = handle
        .object_for_protocol_id(&peer.id, &TEST_THING, 4)
        .expect("there");
    let others = handle
        .object_for_protocol_id(&other.id, &TEST_FACTORY, 3)
        .expect("there");
    let file = File::open("/dev/null").expect("a descriptor");
    let refused: Vec<Message<ObjectId, BorrowedFd<'_>>> = vec![
        // An opcode it has not.
        Message {
            sender_id: factory.clone(),
            opcode: 3,
            args: [].into_iter().collect(),
        },
        // Another signature.
        Message {
            sender_id: factory.clone(),
            opcode: TOLD,
            args: [Argument::Uint(1)].into_iter().collect(),
        },
        Message {
            sender_id: factory.clone(),
            opcode: TOLD,
            args: [].into_iter().collect(),
        },
        Message {
            sender_id: factory.clone(),
            opcode: TOLD,
            args: [Argument::Fd(file.as_fd())].into_iter().collect(),
        },
        // Of another client's object.
        Message {
            sender_id: ObjectId::null(),
            opcode: 0,
            args: [].into_iter().collect(),
        },
    ];
    for message in refused {
        assert!(handle.send_event(message).is_err());
    }
    assert!(
        handle
            .send_event(Message {
                sender_id: others,
                opcode: TOLD,
                args: [Argument::Array(Box::default())].into_iter().collect()
            })
            .is_ok()
    );
    // A destructor event destroys its object.
    handle
        .send_event(Message {
            sender_id: thing.clone(),
            opcode: 0,
            args: [].into_iter().collect(),
        })
        .expect("sent");
    assert!(handle.object_info(&thing).is_err());
    display.flush_clients().expect("flushed");
    assert_eq!(
        peer.events(),
        [(4, 0, Vec::new()), (1, 1, 4_u32.to_ne_bytes().to_vec())]
    );
    assert!(Peer::error(&peer.events()).is_none());
    display.clean_up(&mut served, &());
    assert_eq!(served.destroyed, ["test_thing@4[0]"]);
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn an_object_made_and_destroyed_by_its_handler_at_once_is_as_any_destroyed() {
    let mut display = display();
    let mut served = Served::new(Making::MakeAndDestroy);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    peer.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert_eq!(served.destroyed, ["test_thing@4[0]"]);
    let events = peer.events();
    assert!(Peer::error(&events).is_none());
    assert!(events.contains(&(1, 1, 4_u32.to_ne_bytes().to_vec())));
    // The id is the client's again.
    peer.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    assert!(Peer::error(&peer.events()).is_none());
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn a_dispatch_says_what_it_read_and_of_whom() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let peer = Peer::new(&display);
    let id = peer.id.clone();
    let error = display
        .dispatch_client(&mut served, &id, &())
        .expect_err("nothing to read");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    peer.send(1, 0, &[2]);
    assert_eq!(
        display
            .dispatch_client(&mut served, &id, &())
            .expect("read"),
        1
    );
    peer.send(9, 0, &[]);
    let error = display
        .dispatch_client(&mut served, &id, &())
        .expect_err("ended");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    let error = display
        .dispatch_client(&mut served, &id, &())
        .expect_err("gone");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(display.dispatch_clients(&mut served, &[id]), 0);
}

/// Verifies: R22.33 (F-14: no client holds the compositor's thread past
/// one read's requests). Technique: boundary -- a socket holding more than
/// one read's bytes of the shortest request the server answers itself, and
/// another client ready beside it. Oracle: specification -- libwayland
/// reads a client once a wake-up; a dispatch hands on what one read of
/// [`crate::bounds::INCOMING_BYTES`] brings, at most
/// [`crate::bounds::MESSAGES`], and the display names the client ready
/// again while its socket holds more.
#[test]
fn a_dispatch_reads_a_client_once_and_names_it_ready_again_while_its_socket_holds_more() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let flooding = Peer::new(&display);
    let other = Peer::new(&display);
    // Three reads' worth of `wl_display.sync`, twelve bytes each, and a
    // request of the other client beside them.
    let sync = Peer::request(1, 0, &[2]);
    let per_read = crate::bounds::INCOMING_BYTES / sync.len();
    flooding.send_raw(&sync.repeat(per_read * 3), &[]);
    other.send(1, 0, &[2]);
    assert_eq!(
        display
            .dispatch_client(&mut served, &flooding.id, &())
            .expect("read"),
        per_read
    );
    assert!(per_read <= crate::bounds::MESSAGES);
    // Both are ready: the rest of the one, the request of the other.
    let mut ready = readable(&display);
    ready.sort_by_key(|id| id.index);
    let mut both = vec![flooding.id.clone(), other.id.clone()];
    both.sort_by_key(|id| id.index);
    assert_eq!(ready, both);
    // One read each turn, the other client's in the first; the rest
    // brought whole, a request cut at a read's end among them.
    let mut turns = Vec::new();
    loop {
        let read = dispatched(&mut display, &mut served);
        if read == 0 {
            break;
        }
        turns.push(read);
    }
    assert_eq!(turns.first(), Some(&(per_read + 1)));
    assert!(turns.iter().all(|read| *read <= per_read + 1), "{turns:?}");
    assert_eq!(turns.iter().sum::<usize>(), per_read * 2 + 1);
    assert_eq!(readable(&display), []);
}

/// The objects of `events` a `wl_callback.done` was sent on.
fn done(events: &[Event]) -> Vec<u32> {
    events
        .iter()
        .filter(|(sender, opcode, _)| *sender != 1 && *opcode == 0)
        .map(|(sender, _, _)| *sender)
        .collect()
}

/// Verifies: R22.33. Technique: boundary -- a client that names a fresh
/// id at each `wl_display.sync`, each callback freed once done, as
/// archreview-r168's probe did, up to the bound and one past it. Oracle:
/// specification -- every id within the bound is served, a freed one
/// again, and the next past it ends the client with `no_memory`, in words
/// that name the bound; a neighbour is served on (archreview-r168-2).
#[test]
fn a_client_naming_fresh_ids_is_ended_at_the_bound_and_its_neighbour_served_on() {
    let bound = 8_u32;
    let mut display = bounded(usize::try_from(bound).expect("few"));
    let mut served = Served::new(Making::Make);
    let mut hostile = Peer::new(&display);
    let mut neighbour = Peer::new(&display);
    for id in 2..=bound {
        hostile.send(1, 0, &[id]);
    }
    // A freed id below the bound, taken again.
    hostile.send(1, 0, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let mut answered: Vec<u32> = (2..=bound).collect();
    answered.push(2);
    assert_eq!(done(&hostile.events()), answered);
    hostile.send(1, 0, &[bound + 1]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert_eq!(
        Peer::error(&hostile.events()),
        Some((
            1,
            NO_MEMORY,
            "wl_display#1.sync: new id 9 is past the ids one client may take".to_owned()
        ))
    );
    assert_eq!(hostile.reasons(), ["error 2"]);
    assert!(hostile.ended_once_closed());
    neighbour.send(1, 0, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert_eq!(done(&neighbour.events()), [2]);
}

/// Verifies: R22.33. Technique: boundary -- a bind whose new id is the
/// next past the bound. Oracle: specification -- the bind is refused with
/// `no_memory` on the display, said of the registry's request, before its
/// global is judged, as every new id is reserved first.
#[test]
fn a_bind_past_the_bound_ends_its_client_with_no_memory() {
    let mut display = bounded(2);
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    // The display's 1 and the registry's 2 are the bound's two ids.
    peer.bind(3);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            1,
            NO_MEMORY,
            "wl_registry#2.bind: new id 3 is past the ids one client may take".to_owned()
        ))
    );
    assert_eq!(served.seen, Vec::<String>::new());
}

/// Verifies: R22.33. Technique: boundary -- the compositor makes objects
/// for a client up to the server's side's bound and one past it. Oracle:
/// specification -- the one past it is refused and its client ended with
/// `no_memory`, in words that name the bound.
#[test]
fn an_object_the_compositor_makes_past_the_bound_ends_its_client() {
    let mut display = bounded(2);
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    dispatched(&mut display, &mut served);
    let handle = display.handle().backend_handle();
    let made: Vec<u32> = (0..2)
        .map(|_| {
            handle
                .create_object::<Served>(&peer.id, &TEST_THING, 1, Arc::new(Object))
                .expect("made")
                .protocol_id()
        })
        .collect();
    assert_eq!(made, [0xFF00_0000, 0xFF00_0001]);
    assert!(
        handle
            .create_object::<Served>(&peer.id, &TEST_THING, 1, Arc::new(Object))
            .is_err()
    );
    display.flush_clients().expect("flushed");
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            1,
            NO_MEMORY,
            "wl_display#1: the objects the compositor made for the client are past the ids one \
             may take"
                .to_owned()
        ))
    );
    assert_eq!(peer.reasons(), ["error 2"]);
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn the_handle_reaches_clients_objects_and_data_and_ends_a_client_said_so() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    dispatched(&mut display, &mut served);
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&peer.id, &TEST_FACTORY, 3)
        .expect("there");
    assert!(
        handle
            .object_for_protocol_id(&peer.id, &TEST_THING, 3)
            .is_err()
    );
    assert_eq!(
        handle.get_client(factory.clone()).expect("its client"),
        peer.id
    );
    assert!(handle.get_client(ObjectId::null()).is_err());
    let mut objects = Vec::new();
    handle
        .with_all_objects_for(&peer.id, |object| objects.push(object.to_string()))
        .expect("its objects");
    assert_eq!(
        objects,
        ["wl_display@1[0]", "wl_registry@2[0]", "test_factory@3[0]"]
    );
    assert!(
        handle
            .get_object_data_any(&factory)
            .expect("data")
            .downcast::<Object>()
            .is_ok()
    );
    let made = handle
        .create_object::<Served>(&peer.id, &TEST_THING, 1, Arc::new(Object))
        .expect("made");
    assert_eq!(made.protocol_id(), 0xFF00_0000);
    // A display of another state type is reached by no typed call.
    assert!(
        handle
            .create_object::<()>(&peer.id, &TEST_THING, 1, Arc::new(Unit))
            .is_err()
    );
    assert!(
        handle
            .initialise::<Served>(&made, Arc::new(Object))
            .is_err()
    );
    handle.destroy_object::<Served>(&made).expect("destroyed");
    assert!(handle.destroy_object::<Served>(&made).is_err());
    let weak = handle.downgrade();
    assert!(weak.upgrade().is_some());
    assert_eq!(handle.queued_descriptors(&peer.id), 0);
    handle.post_display_error(&peer.id, 9, "said");
    handle.post_display_error(&peer.id, 9, "said twice");
    assert_eq!(Peer::error(&peer.events()), Some((1, 9, "said".to_owned())));
    handle.kill_client(&peer.id, DisconnectReason::ConnectionClosed);
    assert_eq!(peer.reasons(), ["error 9"]);
    display.clean_up(&mut served, &());
    assert!(handle.get_client_data(&peer.id).is_err());
    drop(display);
    assert!(weak.upgrade().is_none() || handle.get_client_data(&peer.id).is_err());
}

/// An object of a display of no state.
struct Unit;

impl ObjectData<()> for Unit {
    fn request(
        self: Arc<Self>,
        _: &Handle,
        (): &mut (),
        _: ClientId,
        _: Message<ObjectId, Kept<OwnedFd>>,
    ) {
    }

    fn destroyed(self: Arc<Self>, _: &Handle, (): &mut (), _: ClientId, _: ObjectId) {}
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn a_request_s_array_reaches_its_handler_whole() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    peer.send(
        3,
        CARRY,
        &[
            5,
            u32::from_ne_bytes(*b"abcd"),
            u32::from_ne_bytes(*b"e\0\0\0"),
        ],
    );
    dispatched(&mut display, &mut served);
    assert_eq!(served.seen, ["test_factory@3[0].6", "abcde"]);
    assert!(Peer::error(&peer.events()).is_none());
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification
/// (libwayland's `registry_bind`: an id the client may not take).
#[test]
fn a_bind_to_an_id_the_client_may_not_take_ends_it_with_invalid_method() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.send(1, 1, &[2]);
    let mut words = vec![1];
    words.extend(string("test_factory"));
    // The next id is 3: 9 is past it.
    words.extend([3, 9]);
    peer.send(2, 0, &words);
    dispatched(&mut display, &mut served);
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            1,
            INVALID_METHOD,
            "wl_registry#2.bind: new id 9 is not the client's to take".to_owned()
        ))
    );
    assert_eq!(served.seen, Vec::<String>::new());
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn an_event_naming_no_object_or_one_of_another_interface_is_refused_and_one_of_its_own_is_sent() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    peer.send(3, MAKE, &[4]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _made = peer.events();
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&peer.id, &TEST_FACTORY, 3)
        .expect("the factory");
    let thing = handle
        .object_for_protocol_id(&peer.id, &TEST_THING, 4)
        .expect("the thing");
    let pointed = |object: ObjectId| -> Message<ObjectId, BorrowedFd<'static>> {
        Message {
            sender_id: factory.clone(),
            opcode: POINTED,
            args: [Argument::Object(object)].into_iter().collect(),
        }
    };
    // The null object where the argument allows none, and an object of
    // another interface than the argument's.
    assert!(handle.send_event(pointed(ObjectId::null())).is_err());
    assert!(handle.send_event(pointed(factory.clone())).is_err());
    handle.send_event(pointed(thing)).expect("sent");
    display.flush_clients().expect("flushed");
    assert_eq!(peer.events(), [(3, POINTED, 4_u32.to_ne_bytes().to_vec())]);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn an_event_longer_than_the_wire_carries_ends_its_client_and_one_after_is_dropped() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _bound = peer.events();
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&peer.id, &TEST_FACTORY, 3)
        .expect("the factory");
    let told = |bytes: usize| -> Message<ObjectId, BorrowedFd<'static>> {
        Message {
            sender_id: factory.clone(),
            opcode: TOLD,
            args: [Argument::Array(Box::new(vec![7_u8; bytes]))]
                .into_iter()
                .collect(),
        }
    };
    // A header and the array's length word leave the longest message 12
    // bytes short of the array's.
    handle
        .send_event(told(wire::LONGEST - 11))
        .expect("its client ended");
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            1,
            IMPLEMENTATION,
            "test_factory#3.told: the event would be longer than the wire carries".to_owned()
        ))
    );
    // Ended, it is sent nothing more, and nothing is said of it; it reads
    // its end once the clean-up closed its connection.
    handle.send_event(told(1)).expect("dropped");
    display.flush_clients().expect("flushed");
    assert_eq!(peer.events(), []);
    display.clean_up(&mut served, &());
    assert!(peer.ended_once_closed());
    assert_eq!(peer.reasons(), [format!("error {IMPLEMENTATION}")]);
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn the_server_destroys_an_object_it_serves_itself_and_runs_no_destructor() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.send(1, 1, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _globals = peer.events();
    let handle = display.handle().backend_handle();
    let registry = handle
        .object_for_protocol_id(&peer.id, &WL_REGISTRY_INTERFACE, 2)
        .expect("the registry");
    // No handler's data: the display serves it itself.
    assert!(handle.get_object_data_any(&registry).is_err());
    handle
        .destroy_object::<Served>(&registry)
        .expect("destroyed");
    display.clean_up(&mut served, &());
    assert_eq!(served.destroyed, Vec::<String>::new());
    display.flush_clients().expect("flushed");
    assert_eq!(peer.events(), [(1, 1, 2_u32.to_ne_bytes().to_vec())]);
    assert_eq!(peer.reasons(), Vec::<String>::new());
}

/// Verifies: R22.32. Technique: state-transition. Oracle: specification.
#[test]
fn the_handle_answers_for_a_client_gone_and_a_global_removed_and_changes_nothing() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let gone = Peer::new(&display);
    let mut other = Peer::new(&display);
    for peer in [&gone, &other] {
        peer.send(1, 1, &[2]);
    }
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _globals = other.events();
    let handle = display.handle().backend_handle();
    let registry = handle
        .object_for_protocol_id(&gone.id, &WL_REGISTRY_INTERFACE, 2)
        .expect("the registry");
    // A global made and disabled while a client with a registry is ended
    // is told to the others alone.
    handle.kill_client(&gone.id, DisconnectReason::ConnectionClosed);
    let second = handle.create_global::<Served>(&TEST_THING, 1, Arc::new(Factory));
    handle.disable_global(&second);
    display.flush_clients().expect("flushed");
    let mut announced = vec![2_u32];
    announced.extend(string("test_thing"));
    announced.push(1);
    let announced: Vec<u8> = announced
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .collect();
    assert_eq!(
        other.events(),
        [(2, 0, announced), (2, 1, 2_u32.to_ne_bytes().to_vec())]
    );
    display.clean_up(&mut served, &());
    // Of the client gone, nothing is said, sent or kept.
    handle.post_error(&registry, 1, "gone");
    handle.post_display_error(&gone.id, 1, "gone");
    handle.flush(Some(&gone.id)).expect("nothing to send");
    display.forget_destroyed(&gone.id, &registry);
    assert!(handle.get_client_data(&gone.id).is_err());
    // A global removed is no global to disable or remove.
    handle.remove_global(&second);
    handle.disable_global(&second);
    handle.remove_global(&second);
    assert!(handle.global_info(&second).is_err());
    assert_eq!(other.reasons(), Vec::<String>::new());
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn the_display_and_its_handles_say_what_they_hold() {
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let peer = Peer::new(&display);
    peer.bind(3);
    dispatched(&mut display, &mut served);
    let said = format!("{display:?}");
    for part in [
        "State { clients: [Client { id: ClientId",
        "killed: false",
        "Registry { globals: 1, registries: 1",
    ] {
        assert!(said.contains(part), "{part} in {said}");
    }
    let handle = display.handle();
    assert_eq!(format!("{handle:?}"), "DisplayHandle { .. }");
    assert_eq!(format!("{:?}", handle.backend_handle()), "Handle { .. }");
    assert_eq!(
        format!("{:?}", handle.backend_handle().downgrade()),
        "WeakHandle { .. }"
    );
    let role = crate::map::Role::<Served>::Served(Arc::new(Object));
    assert_eq!(format!("{role:?}"), "Served");
}

/// The variable that names the one test of this module a process runs as
/// its own.
const ALONE: &str = "ATOMOS_WAYLAND_SERVER_TEST_ALONE";

/// Whether this process is the test `name`'s own, which then runs its
/// body; where it is not, this test binary is run again for that test
/// alone, and its pass asserted. A fault of the table of descriptors is
/// the whole process's -- its limit, and what it holds -- so a test that
/// makes one, or counts what the process holds, runs where no other test
/// meets the fault or opens a descriptor the count sees.
fn own_process(name: &str) -> bool {
    if std::env::var_os(ALONE).is_some_and(|alone| alone == name) {
        return true;
    }
    let test = format!("display::tests::{name}");
    let out = atomos_testkit::run::test_output(&test, ALONE, name, Timeout::Start)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(said.contains("1 passed"), "{said}");
    false
}

/// How many descriptors the process holds: its table's entries, as the
/// kernel lists them (`proc_pid_fd(5)`), the one the listing reads among
/// them at every count alike.
fn held_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("the table of descriptors listed")
        .count()
}

/// Verifies: R22.33 (what is queued for a client is bounded: the
/// descriptors, `bounds::OUTGOING_DESCRIPTORS`). Technique: fault-injection
/// -- a client that reads nothing, the send buffer of its connection's
/// socket at the kernel's least (`SO_SNDBUF`), sent events that each carry
/// a descriptor. Oracle: specification: once more than the bound wait, the
/// client is ended without a word -- `backlogged`, its events' bytes far
/// within their own bound -- and reads its end and no `wl_display.error`;
/// every duplicate queued for it is closed with its connection, so that the
/// process holds what it held, less the connection's socket.
#[test]
fn a_client_that_reads_nothing_is_ended_past_the_outgoing_bound_of_descriptors() {
    if !own_process("a_client_that_reads_nothing_is_ended_past_the_outgoing_bound_of_descriptors") {
        return;
    }
    // Each event waiting holds a duplicate of its descriptor.
    atomos_testkit::descriptors::room_for(256);
    let mut display = display();
    let mut served = Served::new(Making::Make);
    // The kernel holds the size asked at its least: the socket takes a few
    // of the events' records, and the rest wait in the connection.
    let mut deaf = Peer::with_send_buffer(&display, 1);
    deaf.bind(3);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _bound = deaf.events();
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&deaf.id, &TEST_FACTORY, 3)
        .expect("the factory");
    let file = File::open("/dev/null").expect("a descriptor");
    let before = held_descriptors();
    let mut events: usize = 0;
    while deaf.reasons().is_empty() {
        handle
            .send_event(Message {
                sender_id: factory.clone(),
                opcode: HANDED,
                args: [Argument::Fd(file.as_fd())].into_iter().collect(),
            })
            .expect("sent");
        events += 1;
        assert!(events <= 64 * OUTGOING_DESCRIPTORS, "never ended");
    }
    assert_eq!(deaf.reasons(), ["backlogged"]);
    assert!(events > OUTGOING_DESCRIPTORS, "{events} events");
    // Eight bytes an event, none past the bound of bytes: the descriptors
    // ended it.
    let unsent = handle.unsent(&deaf.id);
    assert!(0 < unsent && unsent < OUTGOING_BYTES, "{unsent} bytes");
    display.clean_up(&mut served, &());
    let read = deaf.events();
    assert!(
        read.iter()
            .all(|(sender, opcode, bytes)| (*sender, *opcode) == (3, HANDED) && bytes.is_empty()),
        "{read:?}"
    );
    assert_eq!(Peer::error(&read), None);
    assert!(deaf.ended_once_closed());
    assert_eq!(held_descriptors(), before - 1);
}

/// Verifies: R22.33 (a receive the kernel cut is said, never served as
/// whole). Technique: fault-injection -- the process's table of
/// descriptors held full but for one (`atomos_testkit::descriptors::Full`),
/// so that the kernel installs the first of the two descriptors a client
/// sends beside a request and cuts the second (`MSG_CTRUNC`, `unix(7)`).
/// Oracle: specification: that client is told `wl_display.error`
/// `implementation` on its display, in the server's words, and ended, and
/// no request of the receive is served; another client is served on; the
/// descriptor the kernel installed is closed, so that the process holds
/// what it held, less the ended connection's socket.
#[test]
fn descriptors_the_kernel_cut_from_a_full_table_end_their_client_with_implementation() {
    if !own_process(
        "descriptors_the_kernel_cut_from_a_full_table_end_their_client_with_implementation",
    ) {
        return;
    }
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut cut = Peer::new(&display);
    let mut other = Peer::new(&display);
    let file = File::open("/dev/null").expect("a descriptor");
    // A sync, with two descriptors beside it that it does not take, sent
    // before the table is full: the kernel refuses to carry descriptors
    // for a sender whose user has more in flight than its limit allows.
    cut.send_raw(&Peer::request(1, 0, &[2]), &[file.as_fd(), file.as_fd()]);
    let before = held_descriptors();
    let mut full = atomos_testkit::descriptors::Full::held();
    full.free();
    dispatched(&mut display, &mut served);
    drop(full);
    let told = cut.events();
    assert_eq!(told.len(), 1, "no sync answered: {told:?}");
    assert_eq!(
        Peer::error(&told),
        Some((
            1,
            IMPLEMENTATION,
            "wl_display#1: the kernel closed descriptors the client sent: the compositor's table \
             of descriptors was full (MSG_CTRUNC)"
                .to_owned()
        ))
    );
    assert!(cut.ended_once_closed());
    assert_eq!(cut.reasons(), [format!("error {IMPLEMENTATION}")]);
    assert_eq!(display.handle().descriptors().held(&cut.id), 0);
    other.send(1, 0, &[2]);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let done = other.events();
    assert!(
        done.iter()
            .any(|(sender, opcode, _)| (*sender, *opcode) == (2, 0)),
        "{done:?}"
    );
    assert_eq!(held_descriptors(), before - 1);
}

/// Verifies: R22.33. Technique: fault-injection -- the process's table of
/// descriptors held full (`atomos_testkit::descriptors::Full`) while an
/// event's descriptor is duplicated. Oracle: specification: an event
/// whose descriptor cannot be duplicated ends its client with
/// `implementation`, said of the event, and is sent no more; the process
/// holds what it held, less the ended connection's socket.
#[test]
fn a_server_out_of_descriptors_ends_a_client_it_cannot_send_to() {
    if !own_process("a_server_out_of_descriptors_ends_a_client_it_cannot_send_to") {
        return;
    }
    let mut display = display();
    let mut served = Served::new(Making::Make);
    let mut peer = Peer::new(&display);
    peer.bind(3);
    dispatched(&mut display, &mut served);
    display.flush_clients().expect("flushed");
    let _bound = peer.events();
    let handle = display.handle().backend_handle();
    let factory = handle
        .object_for_protocol_id(&peer.id, &TEST_FACTORY, 3)
        .expect("the factory");
    let file = File::open("/dev/null").expect("a descriptor");
    let before = held_descriptors();
    let full = atomos_testkit::descriptors::Full::held();
    let sent = handle.send_event(Message {
        sender_id: factory,
        opcode: HANDED,
        args: [Argument::Fd(file.as_fd())].into_iter().collect(),
    });
    drop(full);
    sent.expect("its client ended");
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            1,
            IMPLEMENTATION,
            "test_factory#3.handed: a descriptor of the event could not be duplicated".to_owned()
        ))
    );
    display.clean_up(&mut served, &());
    assert!(peer.ended_once_closed());
    assert_eq!(peer.reasons(), [format!("error {IMPLEMENTATION}")]);
    assert_eq!(held_descriptors(), before - 1);
}
