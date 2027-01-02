// SPDX-License-Identifier: Apache-2.0

//! The server's side of the Wayland wire reading what a client sends
//! (`atomos_wayland_server`, roadmap M22.5): any bytes, in any chunks, each
//! with up to 28 descriptors beside it, read by a display that serves
//! `wl_display`, `wl_registry` and a global whose requests take every kind
//! of argument -- a new object, a descriptor, a string, an object, numbers,
//! an array, a destructor, and one of a later version. What is checked,
//! and nothing more:
//!
//! - nothing panics;
//! - once the display read all it was sent -- dispatching while the client
//!   is ready, one read a dispatch (`bounds::READS`) --, every descriptor
//!   the client sent is counted in
//!   the display's ledger, and no more than the bound,
//!   `bounds::DESCRIPTORS`, whether it waits in the connection or a request
//!   took it and the handler keeps it -- as the request handed it, its
//!   count with it (`take` keeps its descriptor, `late` lets every kept
//!   one go): the descriptors waiting and those kept are together the
//!   number counted;
//! - once the client hangs up and the display cleans up, the client is
//!   gone, its objects with it, its count is none, and the process holds
//!   exactly the descriptors it held before the input: every descriptor
//!   the client sent was closed, whether a request took it or not.
//!
//! A descriptor a handler keeps is kept as a pool's is. The client is any
//! program the person runs, and every app.
//!
//! Its seeds are a sync, a global bound and an object made, given a
//! descriptor and destroyed, every kind of argument, a string's length past
//! its frame, a request without its descriptor, descriptors beside
//! requests that take none past the bound, descriptors kept past the
//! bound, descriptors kept, let go and followed by strays, a frame split
//! over two sends, a size word past the longest message, a
//! `wl_registry.bind` of a null interface (R92-4) and an object made with a
//! new id of the server's range.
//!
//! Checksums: none.

use std::any::Any;
use std::convert::Infallible;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Weak};

use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_wayland_server::bounds::DESCRIPTORS;
use atomos_wayland_server::protocol::{
    AllowNull, Argument, ArgumentType, Interface, Message, MessageDesc, same_interface,
};
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, Handle,
    InvalidId, Kept, Make, New, ObjectId, Parsed, Permit, Resource, ResourceData, Served, Taken,
    Unread, WeakHandle,
};

/// The most descriptors one chunk carries: what a peer reads at once.
const BESIDE: usize = 28;

/// How many dispatches the display makes at most while the client is
/// ready: one chunk's bytes and descriptors, one read a dispatch, and more.
const MOST_DISPATCHES: usize = 1024;

/// A sink of every kind of argument.
static FUZZ_SINK: Interface = Interface {
    name: "fuzz_sink",
    version: 3,
    requests: &[
        MessageDesc {
            name: "make",
            signature: &[ArgumentType::NewId],
            since: 1,
            is_destructor: false,
            child_interface: Some(&FUZZ_SINK),
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "take",
            signature: &[ArgumentType::Fd, ArgumentType::Uint],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "say",
            signature: &[
                ArgumentType::Str(AllowNull::No),
                ArgumentType::Str(AllowNull::Yes),
            ],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "name",
            signature: &[
                ArgumentType::Object(AllowNull::Yes),
                ArgumentType::Object(AllowNull::No),
            ],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[&FUZZ_SINK, &FUZZ_SINK],
        },
        MessageDesc {
            name: "count",
            signature: &[ArgumentType::Int, ArgumentType::Fixed, ArgumentType::Array],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "destroy",
            signature: &[],
            since: 1,
            is_destructor: true,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "late",
            signature: &[ArgumentType::Fd],
            since: 3,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
    ],
    events: &[],
    c_ptr: None,
};

/// `make`'s opcode: a sink made.
const MAKE: u16 = 0;

/// `take`'s opcode: its descriptor kept.
const TAKE: u16 = 1;

/// `late`'s opcode: every descriptor kept let go.
const LATE: u16 = 6;

/// A sink's request that makes nothing, as the handler reads it.
#[derive(Debug)]
enum Request {
    /// `take`: its descriptor, to be kept.
    Take(Kept<OwnedFd>),
    /// `late`: every descriptor kept let go, its own with them.
    Late(Kept<OwnedFd>),
    /// Any other: its arguments read, and let go.
    Other,
}

/// A sink, as the server holds it: the typed object the protocol's
/// generated code would make, written out for the one interface.
#[derive(Debug, Clone)]
struct Sink {
    id: ObjectId,
    version: u32,
    data: Option<Arc<dyn Any + Send + Sync>>,
    handle: WeakHandle,
}

impl Resource for Sink {
    type Event<'event> = Infallible;
    type Request = Request;
    type Making = New<Self>;

    fn interface() -> &'static Interface {
        &FUZZ_SINK
    }

    fn id(&self) -> ObjectId {
        self.id.clone()
    }

    fn version(&self) -> u32 {
        self.version
    }

    fn data<U: 'static>(&self) -> Option<&U> {
        self.data
            .as_ref()?
            .downcast_ref::<ResourceData<Self, U>>()
            .map(ResourceData::udata)
    }

    fn object_data(&self) -> Option<&Arc<dyn Any + Send + Sync>> {
        self.data.as_ref()
    }

    fn handle(&self) -> &WeakHandle {
        &self.handle
    }

    fn from_id(display: &DisplayHandle, id: ObjectId) -> Result<Self, InvalidId> {
        if !same_interface(id.interface(), &FUZZ_SINK) {
            return Err(InvalidId);
        }
        let version = display.object_info(&id).map_or(0, |info| info.version);
        let data = display.get_object_data(&id).ok();
        Ok(Self {
            id,
            version,
            data,
            handle: display.backend_handle().downgrade(),
        })
    }

    fn send_event(&self, event: Infallible) -> Result<(), InvalidId> {
        match event {}
    }

    fn parse_request(
        display: &DisplayHandle,
        message: Message<ObjectId, Kept<OwnedFd>>,
        permit: Permit,
    ) -> Result<(Self, Parsed<Request, New<Self>>), Unread> {
        let unread = Unread::BadMessage {
            sender_id: message.sender_id.clone(),
            interface: FUZZ_SINK.name,
            opcode: message.opcode,
        };
        let Ok(me) = Self::from_id(display, message.sender_id.clone()) else {
            return Err(unread);
        };
        let opcode = message.opcode;
        let mut arguments = message.args.into_iter();
        let read = match (opcode, arguments.next()) {
            (MAKE, Some(Argument::NewId(id))) => Self::from_id(display, id)
                .ok()
                .map(|sink| Parsed::Making(permit.new_object(sink))),
            (TAKE, Some(Argument::Fd(descriptor))) => {
                Some(Parsed::Request(Request::Take(descriptor)))
            }
            (LATE, Some(Argument::Fd(descriptor))) => {
                Some(Parsed::Request(Request::Late(descriptor)))
            }
            (MAKE | TAKE | LATE, _) => None,
            _ => Some(Parsed::Request(Request::Other)),
        };
        read.map(|read| (me, read)).ok_or(unread)
    }

    fn write_event<'event>(
        &self,
        _display: &DisplayHandle,
        event: Infallible,
    ) -> Result<Message<ObjectId, BorrowedFd<'event>>, InvalidId> {
        match event {}
    }

    fn __set_object_data(&mut self, data: Arc<dyn Any + Send + Sync + 'static>) {
        self.data = Some(data);
    }
}

impl<U, D: Make<Sink, U>> Served<U, D> for Sink {
    fn make(
        state: &mut D,
        client: &Client,
        resource: &Self,
        making: New<Self>,
        data: &U,
        display: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        <D as Make<Self, U>>::make(state, client, resource, making, data, display, data_init)
    }
}

/// The display's state: the descriptors each `take` handed on, kept as a
/// compositor's handler keeps a pool's or a buffer's -- as the request
/// handed them, the count they came with going with them, which `counted`
/// checks.
#[derive(Debug, Default)]
struct Fuzzer {
    kept: Vec<Kept<OwnedFd>>,
}

impl GlobalDispatch<Sink, ()> for Fuzzer {
    fn bind(
        _state: &mut Self,
        _display: &DisplayHandle,
        _client: &Client,
        resource: New<Sink>,
        (): &(),
        data_init: &mut DataInit<'_, Self>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl Dispatch<Sink, ()> for Fuzzer {
    fn request(
        state: &mut Self,
        _client: &Client,
        _resource: &Sink,
        request: Request,
        (): &(),
        _display: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            Request::Take(descriptor) => state.kept.push(descriptor),
            Request::Late(descriptor) => {
                state.kept.clear();
                drop(descriptor);
            }
            Request::Other => {}
        }
    }
}

impl Make<Sink, ()> for Fuzzer {
    fn make(
        _state: &mut Self,
        _client: &Client,
        _resource: &Sink,
        making: New<Sink>,
        (): &(),
        _display: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) -> Taken {
        // Made, as the handler's one way of taking it other than a refusal.
        data_init.init(making, ()).1
    }
}

/// The descriptors the process holds.
fn open() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

/// The ledger agrees with the descriptors waiting and those kept, within
/// the bound.
fn counted(handle: &Handle, client: &ClientId, fuzzer: &Fuzzer) {
    let held = handle.descriptors().held(client);
    assert!(
        held <= DESCRIPTORS,
        "{held} descriptors counted, past the bound"
    );
    if handle.get_client_data(client).is_ok() {
        assert_eq!(
            held,
            handle.queued_descriptors(client) + fuzzer.kept.len(),
            "a descriptor waiting or kept uncounted"
        );
    }
}

/// Whether the socket the display serves the client by, `socket`, is
/// readable now -- something to read, hung up, or shut --, as the
/// compositor's loop names a client ready: never once the display let the
/// client go, and its socket with it.
fn ready(socket: &Weak<UnixStream>) -> bool {
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    let Some(socket) = socket.upgrade() else {
        return false;
    };
    let mut asked = [PollFd::new(&*socket, PollFlags::IN)];
    let now = atomos_syscall::time::Timespec::from(std::time::Duration::ZERO);
    match poll(&mut asked, Some(&now)) {
        Ok(_) => asked[0]
            .revents()
            .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERROR),
        Err(error) => panic!("the client's socket could not be asked: {error}"),
    }
}

/// The display dispatches `client` while it is ready, as the compositor's
/// loop names it at each turn, by the reader the compositor calls for each
/// client its loop named: one dispatch reads it once (`bounds::READS`).
fn drained(
    display: &mut Display<Fuzzer>,
    fuzzer: &mut Fuzzer,
    client: &ClientId,
    socket: &Weak<UnixStream>,
) {
    for _ in 0..MOST_DISPATCHES {
        let _dispatched = display.dispatch_client(fuzzer, client, &());
        if !ready(socket) {
            return;
        }
    }
    panic!("the client stayed ready past {MOST_DISPATCHES} dispatches");
}

/// One run: `data` as chunks, each a length byte, a byte whose remainder
/// by 29 is how many descriptors go beside it, and its bytes.
fn exercise(data: &[u8], spare: &File) {
    let before = open();
    {
        let mut display = Display::<Fuzzer>::new();
        let handle = display.handle().backend_handle();
        let mut fuzzer = Fuzzer::default();
        let _global = display.handle().create_global::<Fuzzer, Sink, ()>(3, ());
        let Ok((theirs, ours)) = UnixStream::pair() else {
            return;
        };
        let theirs = Arc::new(theirs);
        let socket = Arc::downgrade(&theirs);
        let Ok(client) = display.handle().insert_client(theirs, Arc::new(())) else {
            return;
        };
        let client = client.id();
        let _waiting = ours.set_nonblocking(true);
        let mut rest = data;
        while let [length, beside, after @ ..] = rest {
            let length = usize::from(*length).min(after.len());
            let (chunk, next) = after.split_at(length);
            rest = next;
            let count = usize::from(*beside) % (BESIDE + 1);
            let descriptors: Vec<BorrowedFd<'_>> =
                std::iter::repeat_n(spare.as_fd(), count).collect();
            // A chunk the socket does not take, or of a client ended, is
            // not sent: what follows it goes on.
            if !chunk.is_empty() {
                let _sent = sendmsg(
                    &ours,
                    chunk,
                    &descriptors,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                );
            }
            // The reader the compositor calls for each client ready.
            drained(&mut display, &mut fuzzer, &client, &socket);
            counted(&handle, &client, &fuzzer);
        }
        drop(ours);
        drained(&mut display, &mut fuzzer, &client, &socket);
        display.clean_up(&mut fuzzer, &());
        // What the handler kept, it lets go of as its client goes.
        fuzzer.kept.clear();
        assert!(
            handle.get_client_data(&client).is_err(),
            "the client outlived its hang-up"
        );
        assert!(
            handle.with_all_objects_for(&client, |_| {}).is_err(),
            "its objects outlived it"
        );
        assert_eq!(
            handle.descriptors().held(&client),
            0,
            "its count outlived it"
        );
    }
    assert_eq!(open(), before, "a descriptor the client sent stayed open");
}

/// The descriptor every chunk's descriptors are duplicates of, or the end
/// of the run.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn spare() -> File {
    File::open("/dev/null").unwrap_or_else(|error| {
        eprintln!("read_wire_message: /dev/null could not be opened: {error}");
        std::process::exit(3);
    })
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(spare, |spare, data| exercise(data, spare));
}
