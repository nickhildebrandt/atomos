// SPDX-License-Identifier: Apache-2.0

//! How a request that breaks the wire is refused, held to libwayland's
//! refusal (rules R22.32; the review of block wlbackend, and the
//! coordinator's ruling of 2026-12-27): each case the ruling names -- an id
//! that names no object, an opcode the interface does not have, a size word
//! wrong for the arguments, a descriptor missing or too many, a request to
//! a destroyed object, a new id reused, out of order or out of the client's
//! range, a bind above the global's version -- and two corruptions
//! archreview-r152's differential found both judge alike, beside a string
//! without its NUL (the coordinator's ruling R152-7 of 2026-12-30) -- a
//! string's length past the message's end, an object of another interface
//! -- is told as the same raw bytes to libwayland-server and to the tests'
//! compositor on atomos-wayland-server. Each answer is whether a
//! `wl_display.error` comes, the object it names, its code, and whether the
//! connection ends; never the message's words. The places the two judge
//! apart are written as each side's own answer, on purpose: a frame longer
//! than 4,096 bytes, which libwayland waits on and atomos-wayland-server
//! refuses at once; an app id with a NUL inside it, which libwayland cuts
//! at the NUL and serves, and atomos-wayland-server refuses -- the app id
//! is what the compositor's decisions of each app are keyed on; and a size
//! word that is no multiple of four where the frame is whole, which
//! libwayland serves and atomos-wayland-server refuses at the turn that
//! reads it (block wlfindings, 2026-12-30). libwayland-server is
//! the reference itself, Debian's library loaded into this test's process
//! and served through its own C interface by the module [`libwayland`], the
//! one test-only exception to CONTRIBUTING §3 (the coordinator's grant of
//! 2026-12-27, roadmap M22.5): its own code answers each case, and nothing
//! of it is read by hand.

// Only the module that calls libwayland lifts it (§3).
#![deny(unsafe_code)]

mod common;
#[path = "wire_refusals/libwayland.rs"]
mod libwayland;

use std::ffi::CStr;
use std::io::{ErrorKind, Read as _};
use std::marker::PhantomData;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_testkit_programs::wire::{self, DISPLAY, Event};

use common::server::Kept;
use common::{World, memory};

/// The ids a client of the cases gives its objects, in order after
/// `wl_display`'s: its registry, the callback its first sync answers, the
/// compositor and the shared memory it binds, and the callback of the
/// sync that confirms both.
const REGISTRY: u32 = 2;
const LISTED: u32 = 3;
const COMPOSITOR: u32 = 4;
const SHM: u32 = 5;
const BOUND: u32 = 6;

/// The id a client of the cases gives its next new object.
const NEXT: u32 = 7;

/// The ids of the objects a case that reaches a toplevel makes, in order
/// from [`NEXT`]: `xdg_wm_base`, the surface, its `xdg_surface` and its
/// `xdg_toplevel`.
const WM_BASE: u32 = NEXT;
const SURFACE: u32 = NEXT + 1;
const XDG_SURFACE: u32 = NEXT + 2;
const TOPLEVEL: u32 = NEXT + 3;

/// `xdg_wm_base`'s requests the cases send: `create_positioner`,
/// `get_xdg_surface` and `pong`.
const CREATE_POSITIONER: u16 = 1;
const GET_XDG_SURFACE: u16 = 2;
const PONG: u16 = 3;

/// `xdg_surface`'s requests the cases send: `get_toplevel`,
/// `set_window_geometry` and `ack_configure`.
const GET_TOPLEVEL: u16 = 1;
const SET_WINDOW_GEOMETRY: u16 = 3;
const ACK_CONFIGURE: u16 = 4;

/// `xdg_toplevel.set_app_id`.
const SET_APP_ID: u16 = 3;

/// The app id the cases set, and the bytes after the NUL that cuts it.
const APP_ID: &[u8] = b"org.example";
const AFTER_THE_NUL: &[u8] = b"evil";

/// The destructor's opcode, `destroy`, of every interface of xdg-shell and
/// of `wl_surface`.
const DESTROY: u16 = 0;

/// The first id of the server's range: a client may not make an object of
/// it.
const SERVERS: u32 = 0xff00_0000;

/// `wl_compositor.create_region`, and `wl_region`'s `destroy` and `add`.
const CREATE_REGION: u16 = 1;
const REGION_DESTROY: u16 = 0;
const REGION_ADD: u16 = 1;

/// `wl_shm.create_pool`, and `wl_shm.release`, new in its version 2.
const CREATE_POOL: u16 = 0;
const SHM_RELEASE: u16 = 1;

/// The bytes of the pool a case makes.
const POOL: u32 = 4096;

/// `wl_compositor.create_surface`.
const CREATE_SURFACE: u16 = 0;

/// `wl_region.subtract`.
const REGION_SUBTRACT: u16 = 2;

/// `wl_display.error`'s code for a request its server could not read.
const INVALID_METHOD: u32 = 1;

/// `wl_display.error`'s code for a server out of memory.
const NO_MEMORY: u32 = 2;

/// How many times a server is turned, at most, before what a client was
/// sent is read: every answer comes within one or two.
const ROUNDS: usize = 8;

/// What a case's client is told after its prelude.
struct Sent {
    /// The requests, as raw bytes.
    bytes: Vec<u8>,
    /// How many descriptors are sent beside them.
    descriptors: usize,
    /// The id the client's next new object takes after them.
    next: u32,
}

/// What a client bound in its prelude, as its server named it.
struct Bound {
    /// The `wl_compositor` global's name and version.
    compositor: (u32, u32),
    /// The `xdg_wm_base` global's name.
    wm_base: u32,
}

/// One way a request breaks the wire: its name, and what its client sends.
struct Case {
    name: &'static str,
    sent: fn(&Bound) -> Sent,
}

/// Each case, in the ruling's order.
const CASES: [Case; 17] = [
    Case {
        name: "a request to an id that names no object",
        sent: |_| Sent {
            bytes: wire::message(NEXT + 40, 0, &[]),
            descriptors: 0,
            next: NEXT,
        },
    },
    Case {
        name: "an opcode the interface does not have",
        sent: |_| Sent {
            bytes: wire::message(COMPOSITOR, 2, &[]),
            descriptors: 0,
            next: NEXT,
        },
    },
    Case {
        name: "a request newer than its object's version",
        sent: |_| Sent {
            bytes: wire::message(SHM, SHM_RELEASE, &[]),
            descriptors: 0,
            next: NEXT,
        },
    },
    Case {
        name: "a size word shorter than the header",
        sent: |_| Sent {
            bytes: sized(wire::message(DISPLAY, 0, &[NEXT]), 4),
            descriptors: 0,
            next: NEXT + 1,
        },
    },
    Case {
        name: "a size word too short for the arguments",
        sent: |_| Sent {
            bytes: sized(wire::message(COMPOSITOR, CREATE_REGION, &[NEXT]), 8),
            descriptors: 0,
            next: NEXT + 1,
        },
    },
    Case {
        name: "a size word longer than the arguments",
        sent: |_| Sent {
            bytes: wire::message(COMPOSITOR, CREATE_REGION, &[NEXT, 0]),
            descriptors: 0,
            next: NEXT + 1,
        },
    },
    Case {
        name: "a request that takes a descriptor sent without one",
        sent: |_| Sent {
            bytes: wire::message(SHM, CREATE_POOL, &[NEXT, POOL]),
            descriptors: 0,
            next: NEXT + 1,
        },
    },
    Case {
        name: "more descriptors than the request takes",
        sent: |_| Sent {
            bytes: wire::message(SHM, CREATE_POOL, &[NEXT, POOL]),
            descriptors: 2,
            next: NEXT + 1,
        },
    },
    Case {
        name: "a request to an object already destroyed",
        sent: |_| {
            let mut bytes = wire::message(COMPOSITOR, CREATE_REGION, &[NEXT]);
            bytes.extend(wire::message(NEXT, REGION_DESTROY, &[]));
            bytes.extend(wire::message(NEXT, REGION_ADD, &[0, 0, 1, 1]));
            Sent {
                bytes,
                descriptors: 0,
                next: NEXT + 1,
            }
        },
    },
    Case {
        name: "a new id already in use",
        sent: |_| Sent {
            bytes: wire::message(COMPOSITOR, CREATE_REGION, &[COMPOSITOR]),
            descriptors: 0,
            next: NEXT,
        },
    },
    Case {
        name: "a new id past the next",
        sent: |_| Sent {
            bytes: wire::message(COMPOSITOR, CREATE_REGION, &[NEXT + 1]),
            descriptors: 0,
            next: NEXT,
        },
    },
    Case {
        name: "a new id in the server's range",
        sent: |_| Sent {
            bytes: wire::message(COMPOSITOR, CREATE_REGION, &[SERVERS]),
            descriptors: 0,
            next: NEXT,
        },
    },
    Case {
        name: "a null new id",
        sent: |_| Sent {
            bytes: wire::message(COMPOSITOR, CREATE_REGION, &[0]),
            descriptors: 0,
            next: NEXT,
        },
    },
    Case {
        name: "a bind above the global's version",
        sent: |bound| {
            let (name, version) = bound.compositor;
            Sent {
                bytes: wire::bind(REGISTRY, name, "wl_compositor", version + 1, NEXT),
                descriptors: 0,
                next: NEXT + 1,
            }
        },
    },
    Case {
        name: "a string without its NUL",
        sent: |bound| {
            let mut words = wire::string(APP_ID);
            // The length leaves the NUL out: the string's last byte is the
            // app id's own.
            words[0] -= 1;
            app_id(bound, &words)
        },
    },
    Case {
        name: "a string whose length runs past the message's end",
        sent: |bound| {
            let mut words = wire::string(APP_ID);
            words[0] = 200;
            app_id(bound, &words)
        },
    },
    Case {
        name: "an object of another interface",
        sent: |bound| {
            let mut bytes = wire::bind(REGISTRY, bound.wm_base, "xdg_wm_base", 1, WM_BASE);
            // The compositor where the surface is asked for.
            bytes.extend(wire::message(
                WM_BASE,
                GET_XDG_SURFACE,
                &[WM_BASE + 1, COMPOSITOR],
            ));
            Sent {
                bytes,
                descriptors: 0,
                next: WM_BASE + 2,
            }
        },
    },
];

/// A way a request breaks the wire that libwayland and
/// atomos-wayland-server judge apart, on purpose: what each answers, and
/// the app id libwayland served, where it served one.
struct Apart {
    name: &'static str,
    sent: fn(&Bound) -> Sent,
    libwayland: Verdict,
    ours: Verdict,
    served_app_id: Option<&'static [u8]>,
}

/// `wl_display.error`'s `invalid_method` on `wl_display`, the connection
/// ended: how a request the wire refuses is answered.
const REFUSED: Verdict = Verdict::Answered(Answer {
    error: Some((DISPLAY, INVALID_METHOD)),
    ended: true,
});

/// Each place the two judge apart, in archreview-r152's order.
const APART: [Apart; 3] = [
    Apart {
        name: "a frame longer than 4,096 bytes",
        sent: |_| Sent {
            // A sync whose size word says 4,100 bytes: the sync after it
            // is read as part of it, and no more comes.
            bytes: sized(wire::message(DISPLAY, 0, &[NEXT]), 4100),
            descriptors: 0,
            next: NEXT + 1,
        },
        // libwayland waits for the rest of the frame, however long.
        libwayland: Verdict::Waits,
        // atomos-wayland-server refuses a frame no buffer of a peer holds
        // at once (`wire::Framing::TooLong`).
        ours: REFUSED,
        served_app_id: None,
    },
    Apart {
        name: "an app id with a NUL inside it",
        sent: |bound| {
            app_id(
                bound,
                &wire::string(&[APP_ID, b"\0", AFTER_THE_NUL].concat()),
            )
        },
        // libwayland reads the string to its first NUL and serves it.
        libwayland: Verdict::Answered(Answer {
            error: None,
            ended: false,
        }),
        // atomos-wayland-server refuses a string that is not one string:
        // the app id is what the compositor keys each app's decisions on.
        ours: REFUSED,
        served_app_id: Some(APP_ID),
    },
    Apart {
        name: "a size word that is no multiple of four, the frame whole",
        sent: |_| {
            // Fourteen bytes framed: the request's twelve and two after it,
            // so that what follows begins where the size word says.
            let mut bytes = sized(wire::message(COMPOSITOR, CREATE_REGION, &[NEXT]), 14);
            bytes.extend([0, 0]);
            Sent {
                bytes,
                descriptors: 0,
                next: NEXT + 1,
            }
        },
        // libwayland reads the frame the size word says and serves the
        // request in it.
        libwayland: Verdict::Answered(Answer {
            error: None,
            ended: false,
        }),
        // atomos-wayland-server refuses a frame of no whole number of words
        // at the turn that reads it, as the wire format writes none
        // (`wire::Malformed::Unaligned`, since block wlfindings).
        ours: REFUSED,
        served_app_id: None,
    },
];

/// The requests that reach a toplevel: `xdg_wm_base` bound, a surface, its
/// `xdg_surface` and its `xdg_toplevel` ([`TOPLEVEL`]).
fn toplevel(bound: &Bound) -> Vec<u8> {
    let mut bytes = wire::bind(REGISTRY, bound.wm_base, "xdg_wm_base", 1, WM_BASE);
    bytes.extend(wire::message(COMPOSITOR, CREATE_SURFACE, &[SURFACE]));
    bytes.extend(wire::message(
        WM_BASE,
        GET_XDG_SURFACE,
        &[XDG_SURFACE, SURFACE],
    ));
    bytes.extend(wire::message(XDG_SURFACE, GET_TOPLEVEL, &[TOPLEVEL]));
    bytes
}

/// A toplevel reached ([`toplevel`]), and its `set_app_id` of `words`.
fn app_id(bound: &Bound, words: &[u32]) -> Sent {
    let mut bytes = toplevel(bound);
    bytes.extend(wire::message(TOPLEVEL, SET_APP_ID, words));
    Sent {
        bytes,
        descriptors: 0,
        next: TOPLEVEL + 1,
    }
}

/// What a server made of a case: an answer, or none within its bound --
/// the server waiting for more of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Answered(Answer),
    Waits,
}

/// What a server answered a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Answer {
    /// The `wl_display.error` it sent, if it sent one: the object the error
    /// names and its code.
    error: Option<(u32, u32)>,
    /// Whether it ended the connection.
    ended: bool,
}

/// `bytes`, a message, its size word saying `size` bytes whatever it holds.
fn sized(mut bytes: Vec<u8>, size: u16) -> Vec<u8> {
    let header = bytes.get_mut(4..8).expect("a header");
    let word = u32::from_ne_bytes(header.try_into().expect("a word"));
    header.copy_from_slice(&((u32::from(size) << 16) | (word & 0xffff)).to_ne_bytes());
    bytes
}

/// A client's connection, and what it was sent.
struct Connection {
    socket: UnixStream,
    /// Every byte it was sent, in order.
    bytes: Vec<u8>,
    /// Whether the server ended it: its socket read its end, or was reset
    /// by a server that closed it with requests unread.
    ended: bool,
}

impl Connection {
    fn new(socket: UnixStream) -> Self {
        Self {
            socket,
            bytes: Vec::new(),
            ended: false,
        }
    }

    /// The events it was sent, a message cut short at the end left out.
    fn events(&self) -> Vec<Event> {
        wire::events(&self.bytes)
    }

    /// What the socket holds now, read: false where nothing was there.
    fn read(&mut self) -> bool {
        let mut buffer = [0_u8; 4096];
        match self.socket.read(&mut buffer) {
            Ok(0) => {
                self.ended = true;
                true
            }
            Ok(read) => {
                self.bytes
                    .extend_from_slice(buffer.get(..read).unwrap_or_default());
                true
            }
            Err(error) if error.kind() == ErrorKind::ConnectionReset => {
                self.ended = true;
                true
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => false,
            Err(error) => panic!("the client's socket: {}", atomos_error::said(&error)),
        }
    }

    /// `bytes` sent, with `descriptors` copies of a pool's file beside
    /// them.
    fn send(&self, bytes: &[u8], descriptors: usize) {
        let file = memory(u64::from(POOL));
        let beside: Vec<BorrowedFd<'_>> = std::iter::repeat_n(file.as_fd(), descriptors).collect();
        let sent =
            sendmsg(&self.socket, bytes, &beside, SendFlags::NOSIGNAL).expect("the requests sent");
        assert_eq!(sent, bytes.len(), "the requests sent whole");
    }
}

/// A server the cases are told to.
trait Server {
    /// A client's end of a new connection to it.
    fn connected(&mut self) -> Connection;

    /// The server let serve until something more came to `client` or its
    /// connection ended: whether anything did within its bound.
    fn turned(&mut self, client: &mut Connection) -> bool;
}

/// libwayland-server, loaded into the test's process: its own code serves
/// each client ([`libwayland::Reference`]).
struct Libwayland {
    reference: libwayland::Reference,
}

impl Libwayland {
    fn new() -> Self {
        Self {
            reference: libwayland::Reference::new(),
        }
    }
}

impl Server for Libwayland {
    fn connected(&mut self) -> Connection {
        let ours = self.reference.connected();
        ours.set_nonblocking(true).expect("not waiting");
        Connection::new(ours)
    }

    fn turned(&mut self, client: &mut Connection) -> bool {
        (0..ROUNDS).any(|_| {
            self.reference.turn();
            read_all(client)
        })
    }
}

/// The tests' compositor on atomos-wayland-server, its clients taken in by
/// its display, as the crate's other tests serve them.
struct Ours {
    world: World,
}

impl Server for Ours {
    fn connected(&mut self) -> Connection {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let _client = self
            .world
            .display
            .handle()
            .insert_client(theirs, Arc::new(Kept::default()))
            .expect("the client taken");
        ours.set_nonblocking(true).expect("not waiting");
        Connection::new(ours)
    }

    fn turned(&mut self, client: &mut Connection) -> bool {
        (0..ROUNDS).any(|_| {
            self.world.pump();
            read_all(client)
        })
    }
}

/// What `client`'s socket holds now, read: whether anything was there, or
/// the connection ended.
fn read_all(client: &mut Connection) -> bool {
    let mut came = false;
    while !client.ended && client.read() {
        came = true;
    }
    came
}

/// The `wl_display.error` among `events`: the object it names and its
/// code.
fn error_object_and_code(events: &[Event]) -> Option<(u32, u32)> {
    events
        .iter()
        .find(|event| (event.object, event.opcode) == (DISPLAY, 0))
        .and_then(|event| Some((*event.words.first()?, *event.words.get(1)?)))
}

/// `server` let serve until `client` was ended, or answered the sync whose
/// callback is `callback` with no error before it, or sent nothing more
/// within its bound: what it made of it.
fn verdict(server: &mut impl Server, client: &mut Connection, callback: u32) -> Verdict {
    loop {
        let events = client.events();
        let error = error_object_and_code(&events);
        let done = events
            .iter()
            .any(|event| (event.object, event.opcode) == (callback, 0));
        if client.ended || (error.is_none() && done) {
            return Verdict::Answered(Answer {
                error,
                ended: client.ended,
            });
        }
        if !server.turned(client) {
            return Verdict::Waits;
        }
    }
}

/// What `server` answered `client`, as [`verdict`] says it; the test
/// failed where it sent nothing within its bound.
fn answered(server: &mut impl Server, client: &mut Connection, callback: u32) -> Answer {
    match verdict(server, client, callback) {
        Verdict::Answered(answer) => answer,
        Verdict::Waits => panic!("no answer within {ROUNDS} turns"),
    }
}

/// A client of `server` after the prelude every case is told after: the
/// globals listed, `wl_compositor` and `wl_shm` bound at version 1 by the
/// names the server gave them, answered with no error; and what it bound.
/// `name` says whose prelude a failure was.
fn prepared(server: &mut impl Server, name: &str) -> (Connection, Bound) {
    let mut client = server.connected();
    let mut listing = wire::get_registry(REGISTRY);
    listing.extend(wire::sync(LISTED));
    client.send(&listing, 0);
    let listed = answered(server, &mut client, LISTED);
    assert_eq!(
        (listed.error, listed.ended),
        (None, false),
        "{name}: listed"
    );
    let globals = wire::globals(&client.events(), REGISTRY);
    let global = |interface: &str| {
        globals
            .iter()
            .find(|(_, named, _)| named == interface)
            .map_or_else(
                || panic!("{interface} is offered"),
                |&(name, _, version)| (name, version),
            )
    };
    let compositor = global("wl_compositor");
    let wm_base = global("xdg_wm_base").0;
    let mut binding = wire::bind(REGISTRY, compositor.0, "wl_compositor", 1, COMPOSITOR);
    binding.extend(wire::bind(REGISTRY, global("wl_shm").0, "wl_shm", 1, SHM));
    binding.extend(wire::sync(BOUND));
    client.send(&binding, 0);
    let bound = answered(server, &mut client, BOUND);
    assert_eq!((bound.error, bound.ended), (None, false), "{name}: bound");
    (
        client,
        Bound {
            compositor,
            wm_base,
        },
    )
}

/// What `server` made of the requests `sent` writes, told after the
/// prelude ([`prepared`]); `name` says whose prelude a failure was.
fn case_verdict(server: &mut impl Server, name: &str, sent: fn(&Bound) -> Sent) -> Verdict {
    let (mut client, bound) = prepared(server, name);
    // What came before the case holds no error and no answer to its sync,
    // whose callback is a new id: kept, so that a message read in part
    // is read whole.
    let sent = sent(&bound);
    let mut bytes = sent.bytes;
    bytes.extend(wire::sync(sent.next));
    client.send(&bytes, sent.descriptors);
    verdict(server, &mut client, sent.next)
}

/// What `server` answered `case`; the test failed where it answered none.
fn case_answer(server: &mut impl Server, case: &Case) -> Answer {
    match case_verdict(server, case.name, case.sent) {
        Verdict::Answered(answer) => answer,
        Verdict::Waits => panic!("{}: no answer within {ROUNDS} turns", case.name),
    }
}

/// Verifies: R22.32. Technique: decision table -- each way the
/// coordinator's ruling of 2026-12-27 names a request breaking the wire,
/// told as the same raw bytes to two servers, each to a client of its own
/// after the same prelude. Oracle: reference -- libwayland-server 1.23,
/// Debian's, its own code serving in this process (the coordinator's grant
/// of 2026-12-27): whether a `wl_display.error` comes, the object it names,
/// its code and whether the connection ends are libwayland's, in every
/// case: no case is answered otherwise on purpose.
#[test]
fn libwayland_and_the_server_refuse_each_request_that_breaks_the_wire_alike() {
    let mut libwayland = Libwayland::new();
    let mut ours = Ours {
        world: World::new(),
    };
    let mut differences = Vec::new();
    for case in &CASES {
        let theirs = case_answer(&mut libwayland, case);
        let answer = case_answer(&mut ours, case);
        println!(
            "{}: libwayland-server {theirs:?}; atomos-wayland-server {answer:?}",
            case.name
        );
        if answer != theirs {
            differences.push(format!(
                "{}: libwayland-server answered {theirs:?}, atomos-wayland-server {answer:?}",
                case.name
            ));
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Verifies: R22.32. Technique: decision table -- the two places
/// archreview-r152's differential of 300,000 inputs found libwayland-server
/// and atomos-wayland-server judging apart (the coordinator's ruling R152-7
/// of 2026-12-30), and the unaligned size word block wlfindings made the
/// crate refuse, told as the same raw bytes to each, after the same
/// prelude. Oracle: reference and specification -- each side's own answer,
/// written apart on purpose: libwayland 1.23 waits on a frame longer than
/// its buffer, reads a string to its first NUL and serves the app id so
/// cut, and serves a whole frame whose size word is no multiple of four;
/// atomos-wayland-server refuses all three at once. A change that made
/// either side judge as the other fails here, so that a refusal of the
/// crate's does not go lenient unseen, and a libwayland that came to
/// refuse as the crate does is seen.
#[test]
fn libwayland_and_the_server_judge_a_frame_too_long_and_an_app_id_cut_apart() {
    for apart in &APART {
        let mut libwayland = Libwayland::new();
        let mut ours = Ours {
            world: World::new(),
        };
        let _before = libwayland::Reference::served_app_id();
        assert_eq!(
            case_verdict(&mut libwayland, apart.name, apart.sent),
            apart.libwayland,
            "{}: libwayland-server",
            apart.name
        );
        assert_eq!(
            libwayland::Reference::served_app_id()
                .as_deref()
                .map(CStr::to_bytes),
            apart.served_app_id,
            "{}: the app id libwayland-server served",
            apart.name
        );
        assert_eq!(
            case_verdict(&mut ours, apart.name, apart.sent),
            apart.ours,
            "{}: atomos-wayland-server",
            apart.name
        );
    }
}

/// A request a client sends, written for what its prelude bound.
type Written = fn(&Bound) -> Vec<u8>;

/// `server`'s answer to `broken`'s request of `bytes`, beside `neighbour`
/// served after it: the broken client's answer, and whether the
/// neighbour's region was made and destroyed with no error.
fn told_beside(server: &mut impl Server, name: &str, bytes: Written) -> (Answer, Answer) {
    let (mut broken, bound) = prepared(server, name);
    let (mut neighbour, _) = prepared(server, name);
    let mut sent = bytes(&bound);
    sent.extend(wire::sync(NEXT));
    broken.send(&sent, 0);
    let refused = answered(server, &mut broken, NEXT);
    let mut region = wire::message(COMPOSITOR, CREATE_REGION, &[NEXT]);
    region.extend(wire::message(NEXT, REGION_DESTROY, &[]));
    region.extend(wire::sync(NEXT + 1));
    neighbour.send(&region, 0);
    (refused, answered(server, &mut neighbour, NEXT + 1))
}

/// Verifies: R22.32. Technique: error guessing -- the 24 bytes of a
/// `wl_registry.bind` whose interface is a string of length 0, the null
/// string its signature allows none of, and a factory request,
/// `wl_compositor.create_surface`, whose new id is the first of the
/// server's range; each sent by one client beside a neighbour, to each
/// server. Oracle: reference -- libwayland-server 1.23, Debian's, its own
/// code serving in this process (`wl_connection_demarshal`: a null string
/// where none is allowed, and a new id it cannot reserve, are invalid
/// arguments) -- and specification (the protocol ends the client that
/// breaks it, and no other): the client is told `invalid_method` on
/// `wl_display` and ended, and its neighbour's region is made and
/// destroyed after, answered with no error. It closes R92-4 of the
/// architecture review's round 92: on wayland-backend 0.3.17 one such
/// bind stopped the compositor serving every client.
#[test]
fn a_null_interface_bound_or_a_new_id_of_the_server_s_ends_its_client_alone() {
    let requests: [(&str, Written); 2] = [
        ("a bind of a null interface", |bound| {
            // The name, the string's length 0 and no bytes, the version,
            // the new id: 24 bytes with the header.
            let bytes = wire::message(REGISTRY, 0, &[bound.compositor.0, 0, 1, NEXT]);
            assert_eq!(bytes.len(), 24);
            bytes
        }),
        ("a surface made in the server's range", |_| {
            wire::message(COMPOSITOR, CREATE_SURFACE, &[SERVERS])
        }),
    ];
    let refused = Answer {
        error: Some((DISPLAY, INVALID_METHOD)),
        ended: true,
    };
    let served = Answer {
        error: None,
        ended: false,
    };
    for (name, bytes) in requests {
        let mut libwayland = Libwayland::new();
        let mut ours = Ours {
            world: World::new(),
        };
        assert_eq!(
            told_beside(&mut libwayland, name, bytes),
            (refused, served),
            "{name}: libwayland-server"
        );
        assert_eq!(
            told_beside(&mut ours, name, bytes),
            (refused, served),
            "{name}: atomos-wayland-server"
        );
    }
}

/// Every request of the reference's tables a client reaches without an
/// object the reference does not serve, after the prelude that bound
/// `bound`, in the protocol's order; and the callback of the sync after
/// them.
fn every_request(bound: &Bound) -> (Vec<u8>, u32) {
    let compositor = NEXT;
    let region = NEXT + 1;
    let surface = NEXT + 2;
    let wm_base = NEXT + 3;
    let xdg_surface = NEXT + 4;
    let toplevel = NEXT + 5;
    let version = u32::try_from(libwayland::COMPOSITOR_VERSION).expect("a version");
    let mut bytes = wire::bind(
        REGISTRY,
        bound.compositor.0,
        "wl_compositor",
        version,
        compositor,
    );
    bytes.extend(wire::message(compositor, CREATE_REGION, &[region]));
    bytes.extend(wire::message(region, REGION_ADD, &[0, 0, 4, 4]));
    bytes.extend(wire::message(region, REGION_SUBTRACT, &[1, 1, 2, 2]));
    bytes.extend(wire::message(compositor, CREATE_SURFACE, &[surface]));
    // `wl_surface`'s requests in the protocol's order, `frame` apart: a
    // null buffer, an area, the region as the opaque one and no input
    // region, a commit, a transform, a scale, an area, an offset.
    for (opcode, words) in [
        (1, vec![0, 0, 0]),
        (2, vec![0, 0, 1, 1]),
        (4, vec![region]),
        (5, vec![0]),
        (6, vec![]),
        (7, vec![0]),
        (8, vec![1]),
        (9, vec![0, 0, 1, 1]),
        (10, vec![0, 0]),
    ] {
        bytes.extend(wire::message(surface, opcode, &words));
    }
    bytes.extend(wire::message(region, REGION_DESTROY, &[]));
    bytes.extend(wire::bind(
        REGISTRY,
        bound.wm_base,
        "xdg_wm_base",
        1,
        wm_base,
    ));
    bytes.extend(wire::message(
        wm_base,
        GET_XDG_SURFACE,
        &[xdg_surface, surface],
    ));
    bytes.extend(wire::message(xdg_surface, GET_TOPLEVEL, &[toplevel]));
    // `xdg_toplevel`'s requests in the protocol's order, those that take
    // a seat apart: no parent, a title, the app id, the sizes, the states.
    bytes.extend(wire::message(toplevel, 1, &[0]));
    bytes.extend(wire::message(toplevel, 2, &wire::string(b"a title")));
    bytes.extend(wire::message(toplevel, SET_APP_ID, &wire::string(APP_ID)));
    for (opcode, words) in [
        (7, vec![0, 0]),
        (8, vec![0, 0]),
        (9, vec![]),
        (10, vec![]),
        (11, vec![0]),
        (12, vec![]),
        (13, vec![]),
    ] {
        bytes.extend(wire::message(toplevel, opcode, &words));
    }
    bytes.extend(wire::message(
        xdg_surface,
        SET_WINDOW_GEOMETRY,
        &[0, 0, 1, 1],
    ));
    bytes.extend(wire::message(xdg_surface, ACK_CONFIGURE, &[0]));
    bytes.extend(wire::message(wm_base, PONG, &[0]));
    for object in [toplevel, xdg_surface, surface, wm_base] {
        bytes.extend(wire::message(object, DESTROY, &[]));
    }
    bytes.extend(wire::sync(toplevel + 1));
    (bytes, toplevel + 1)
}

/// Verifies: LW-1, LW-4. Technique: state transition -- every function the
/// binding resolves called, and every request of its tables that a client
/// can reach without an object the reference does not serve: of
/// `wl_compositor` at its version 6, `wl_region`, `wl_surface`, and
/// xdg-shell's `xdg_wm_base`, `xdg_surface` and `xdg_toplevel` -- all but
/// the toplevel's `show_window_menu`, `move` and `resize`, which take a
/// seat, and `xdg_surface.get_popup`, which takes a positioner. Oracle:
/// specification (libwayland-server's documentation, xdg-shell's): each is
/// served with no error and the app id set is the one sent; a request that
/// makes an object the reference serves none of -- a frame's callback, a
/// positioner -- is refused out of memory as the module serves it; a wrong
/// type, a missing entry or a description that is not the protocol's would
/// end the client or the process instead.
#[test]
fn the_reference_serves_each_request_of_its_tables_and_refuses_what_it_makes_none_of() {
    let mut libwayland = Libwayland::new();
    let (mut client, bound) = prepared(&mut libwayland, "every request");
    let (bytes, callback) = every_request(&bound);
    let _before = libwayland::Reference::served_app_id();
    client.send(&bytes, 0);
    assert_eq!(
        answered(&mut libwayland, &mut client, callback),
        Answer {
            error: None,
            ended: false
        }
    );
    assert_eq!(
        libwayland::Reference::served_app_id()
            .as_deref()
            .map(CStr::to_bytes),
        Some(APP_ID)
    );
    // A frame's callback, and a positioner: each in a client of its own,
    // which the refusal ends.
    let unserved: [(&str, Written); 2] = [
        ("a frame's callback", |_| {
            let mut bytes = wire::message(COMPOSITOR, CREATE_SURFACE, &[NEXT]);
            bytes.extend(wire::message(NEXT, 3, &[NEXT + 1]));
            bytes
        }),
        ("a positioner", |bound| {
            let mut bytes = wire::bind(REGISTRY, bound.wm_base, "xdg_wm_base", 1, NEXT);
            bytes.extend(wire::message(NEXT, CREATE_POSITIONER, &[NEXT + 1]));
            bytes
        }),
    ];
    for (name, written) in unserved {
        let (mut asking, bound) = prepared(&mut libwayland, name);
        let mut bytes = written(&bound);
        bytes.extend(wire::sync(NEXT + 2));
        asking.send(&bytes, 0);
        assert_eq!(
            answered(&mut libwayland, &mut asking, NEXT + 2).error,
            Some((DISPLAY, NO_MEMORY)),
            "{name}"
        );
    }
}

/// Verifies: LW-2. Technique: state transition -- a reference dropped with
/// a client, and another loaded after it. Oracle: specification
/// (`wl_display_destroy` ends every client; `dlclose(3)` and `dlopen(3)`
/// count): the client's connection ends with the display, and the library
/// loaded again serves as the first did.
#[test]
fn a_reference_dropped_ends_its_clients_and_one_loaded_again_serves() {
    let mut first = Libwayland::new();
    let (mut client, _) = prepared(&mut first, "the first");
    drop(first);
    while !client.ended {
        assert!(client.read(), "the connection ended with the display");
    }
    let mut again = Libwayland::new();
    let (_, bound) = prepared(&mut again, "the second");
    assert!(bound.compositor.1 >= 1);
}

/// Verifies: LW-3. Technique: error guessing -- a client ended by
/// libwayland itself, its objects freed by it, beside one it serves.
/// Oracle: specification (libwayland ends a client that breaks the
/// protocol, and no other): the neighbour's region is made and destroyed
/// after, which uses only objects libwayland still holds.
#[test]
fn a_client_the_reference_ends_leaves_its_neighbour_served() {
    let mut libwayland = Libwayland::new();
    let (mut broken, _) = prepared(&mut libwayland, "the broken");
    let (mut neighbour, _) = prepared(&mut libwayland, "the neighbour");
    let mut bytes = wire::message(COMPOSITOR, 2, &[]);
    bytes.extend(wire::sync(NEXT));
    broken.send(&bytes, 0);
    assert!(answered(&mut libwayland, &mut broken, NEXT).ended);
    let mut bytes = wire::message(COMPOSITOR, CREATE_REGION, &[NEXT]);
    bytes.extend(wire::message(NEXT, REGION_DESTROY, &[]));
    bytes.extend(wire::sync(NEXT + 1));
    neighbour.send(&bytes, 0);
    assert_eq!(
        answered(&mut libwayland, &mut neighbour, NEXT + 1),
        Answer {
            error: None,
            ended: false
        }
    );
}

/// Whether a type may go to another thread, asked of a probe: the method
/// of [`Sendable`] where it may, else [`Unsendable`]'s, which method
/// resolution tries only after it (one more reference taken).
struct Probe<T>(PhantomData<T>);

trait Sendable {
    fn sendable(&self) -> bool {
        true
    }
}

impl<T: Send> Sendable for Probe<T> {}

trait Unsendable {
    fn sendable(&self) -> bool {
        false
    }
}

impl<T> Unsendable for &Probe<T> {}

/// Verifies: LW-5. Technique: partition -- the owner of the display asked
/// whether it may go to another thread, beside a type that may. Oracle:
/// specification (Rust's auto traits): a type holding raw pointers is not
/// `Send`, so libwayland is called from the thread that loaded it alone.
#[test]
fn the_reference_stays_on_the_thread_that_loaded_it() {
    #[expect(
        clippy::needless_borrow,
        reason = "the probe's borrow is what lets method resolution try Sendable first, for a type that is Send as for one that is not"
    )]
    let sendable = (&Probe::<String>(PhantomData)).sendable();
    assert!(sendable);
    assert!(!(&Probe::<libwayland::Reference>(PhantomData)).sendable());
}
