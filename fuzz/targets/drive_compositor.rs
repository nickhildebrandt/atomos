// SPDX-License-Identifier: GPL-3.0-or-later

//! A client of the compositor, driven by the input (§7: every parser
//! boundary; roadmap M22.8): every request it makes goes through the
//! protocol's decoder -- `wayland-backend`'s wire parser -- and then the
//! compositor's own handlers, as one dispatched client among others
//! (`atomos_wayland::clients`). The requests are made from the interfaces'
//! own signatures, so that every global the compositor serves is reached
//! with arguments of the right kinds and the right objects, and with the
//! wrong ones as often: a request is made of any object the client holds,
//! any opcode, and arguments the input chooses -- small numbers, the ends
//! of `i32`, the last serial the compositor sent the object, objects of
//! any interface, strings, arrays, and memory files of any size beside a
//! request that takes one.
//!
//! What must hold, whatever the input: **no handler panics** (each is caught
//! at the client's boundary, which keeps a session alive, but every one is
//! a defect: under AFL its panic hook aborts at the panic itself, and run
//! from stdin the target panics on the failure the clients said), the
//! backend never fails in itself, and a client that hangs up leaves the
//! compositor **no window of its own**.
//!
//! The input is a run of instructions, each a byte and what it takes:
//!
//! | Low two bits | Instruction | Takes |
//! | --- | --- | --- |
//! | 0 | a request | a byte choosing the object among those held, a byte choosing the opcode, then each argument |
//! | 1 | the compositor dispatches, sends what it has, and the client reads it | |
//! | 2 | a global bound | a byte choosing it among those announced, a byte its version |
//! | 3 | the client hangs up, and a new one connects: bit 2 set, served in the input method's role (`ShellRole::InputMethod`), which sees the input method's and the virtual keyboard's globals besides the public ones | |
//!
//! A request's upper bits make it wrong where the wire's decoder must
//! refuse it -- `wayland-backend`'s malformed, missing-descriptor,
//! short-size and unaligned-size paths -- rather than where a handler must:
//!
//! | Bits 2 to 4 | The request | Takes, besides |
//! | --- | --- | --- |
//! | 0 to 3 | as its signature makes it | |
//! | 4 | none: bytes sent as they are | a byte of their count, below 64, then them |
//! | 5 | its size word replaced | a byte, the size: short, unaligned or past the message |
//! | 6 | its first string's or array's length replaced | a number, as an argument takes it |
//! | 7 | its new object's id out of order, past the next | a byte, how far |
//!
//! And bit 5 set, a request that takes a file is sent without it.
//!
//! An argument takes, by its type: a number, a byte -- below 0x80 a small
//! number from -32, below 0xc0 one of the values a protocol's edges are
//! made of (the first stands for the first word of the last event the
//! compositor sent the object, a serial as a rule), else four bytes; a string or an array, a byte of its
//! length and then its bytes; an object, a byte -- 0 none, else one of
//! those held; a file, two bytes of its size and a byte whose low bit seals
//! it against shrinking.
//!
//! The compositor is made afresh for every input, so that every crash
//! replays from its input alone; only the pointer's image, read from the
//! cursor theme and never changed, is read once for every input -- reading
//! it was most of an input's time. A request is never cut where the input
//! does not cut it: what the socket does not take yet waits while the
//! compositor dispatches, as a client's library waits for its socket. The
//! wire is `atomos_testkit::wire`'s, the tests' hostile clients'.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_compositor::cursor;
use atomos_compositor::desktop::Desktop;
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_syscall::net::SendFlags;
use atomos_testkit::wire;
use atomos_wayland::access::{ClientAccess, ShellRole};
use atomos_wayland::clients::{Clients, Dropped};
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland_protocols::input_method::server::zwp_input_method_manager_v2::ZwpInputMethodManagerV2;
use atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1;
use atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_protocols::wayland::server::{
    wl_compositor::WlCompositor, wl_data_device_manager::WlDataDeviceManager, wl_output::WlOutput,
    wl_seat::WlSeat, wl_shm::WlShm, wl_subcompositor::WlSubcompositor,
};
use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase;
use wayland_server::backend::protocol::{AllowNull, ArgumentType, Interface, MessageDesc};
use wayland_server::{Display, Resource as _};

/// The registry's id on every connection: the client asks for it first.
const REGISTRY: u32 = 2;

/// `wl_display`'s requests, which the backend answers itself and
/// `wayland-server` makes no type of: `sync`, whose callback has no
/// requests and is not held, and `get_registry`.
static WL_DISPLAY: Interface = Interface {
    name: "wl_display",
    version: 1,
    requests: &[
        MessageDesc {
            name: "sync",
            signature: &[ArgumentType::NewId],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "get_registry",
            signature: &[ArgumentType::NewId],
            since: 1,
            is_destructor: false,
            child_interface: Some(&WL_REGISTRY),
            arg_interfaces: &[],
        },
    ],
    events: &[],
    c_ptr: None,
};

/// `wl_registry`, whose one request, `bind`, names its interface itself
/// ([`Driven::bind`]).
static WL_REGISTRY: Interface = Interface {
    name: "wl_registry",
    version: 1,
    requests: &[MessageDesc {
        name: "bind",
        signature: &[
            ArgumentType::Uint,
            ArgumentType::Str(AllowNull::No),
            ArgumentType::Uint,
            ArgumentType::NewId,
        ],
        since: 1,
        is_destructor: false,
        child_interface: None,
        arg_interfaces: &[],
    }],
    events: &[],
    c_ptr: None,
};

/// The values a protocol's edges are made of, as words: -1, 0, 1, 2, the
/// ends of a byte, a page, 16 bits and `i32`, and -2; the first stands for
/// the first word of the last event the compositor sent the object.
const EDGES: [u32; 16] = [
    0,
    0xffff_ffff,
    0,
    1,
    2,
    255,
    256,
    4096,
    0xffff,
    0x1_0000,
    0x7fff,
    0x8000,
    0x7fff_ffff,
    0x8000_0000,
    0x7fff_fffe,
    0xffff_fffe,
];

/// What a client may hold: the interfaces of the globals the compositor
/// announces, by name. Another global is announced and never bound.
fn bindable(name: &str) -> Option<&'static Interface> {
    [
        WlCompositor::interface(),
        WlSubcompositor::interface(),
        WlShm::interface(),
        WlOutput::interface(),
        WlSeat::interface(),
        WlDataDeviceManager::interface(),
        ZwpPrimarySelectionDeviceManagerV1::interface(),
        XdgWmBase::interface(),
        ZwpTextInputManagerV3::interface(),
        ZwpInputMethodManagerV2::interface(),
        ZwpVirtualKeyboardManagerV1::interface(),
    ]
    .into_iter()
    .find(|interface| interface.name == name)
}

/// The compositor, and the client the run drives.
struct Driven {
    display: Display<Desktop>,
    desktop: Desktop,
    clients: Clients,
    client: Client,
}

/// The client: its socket, what it holds, and what it heard.
struct Client {
    socket: UnixStream,
    /// Each object it holds, and its interface.
    held: Vec<(u32, &'static Interface)>,
    /// The next id it gives an object: ids are handed out in order.
    next: u32,
    /// The globals announced: name, interface, version.
    globals: Vec<(u32, String, u32)>,
    /// The first word of the last event the compositor sent each object.
    last: HashMap<u32, u32>,
    /// What it has to send and has not yet.
    pending: Vec<u8>,
}

impl Driven {
    /// A compositor whose pointer shows `pointer`, and a client connected.
    fn new(pointer: Option<&cursor::Image>) -> Self {
        let display = Display::<Desktop>::new().expect("a display");
        let output = Output::new(
            Identity {
                name: "FUZZ-1".to_owned(),
                description: "the fuzzer's screen".to_owned(),
                make: "atomos".to_owned(),
                model: "fuzz".to_owned(),
                size_millimetres: Size::default(),
            },
            State {
                mode: Mode {
                    size: Size::new(1280, 800),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: 1,
                location: Point::default(),
            },
        );
        let keymap = KeymapFile::new("xkb_keymap { the fuzzer's };").expect("a keymap");
        let desktop = Desktop::new(
            &display.handle(),
            vec![output],
            keymap,
            pointer.cloned().ok_or(cursor::Error::Missing),
        );
        let mut driven = Self {
            display,
            desktop,
            clients: Clients::new().expect("the deadline's thread"),
            client: Client::connecting(),
        };
        driven.connect(None);
        driven
    }

    /// A new client connected, served in `role` as the compositor serves
    /// one, its registry asked for and its globals heard.
    fn connect(&mut self, role: Option<ShellRole>) {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let _served = self
            .clients
            .insert(
                &mut self.display.handle(),
                ours,
                Arc::new(role.map_or_else(ClientAccess::public, ClientAccess::shell)),
            )
            .expect("served");
        self.client = Client::connecting();
        theirs
            .set_nonblocking(true)
            .expect("a socket made non-blocking");
        self.client.socket = theirs;
        self.client.pending.extend(wire::get_registry(REGISTRY));
        self.client.held.push((REGISTRY, &WL_REGISTRY));
        self.client.next = REGISTRY + 1;
        self.turn();
    }

    /// What the client queued, sent; the compositor dispatches and sends;
    /// the client reads.
    fn turn(&mut self) {
        self.send();
        self.dispatch();
    }

    /// The compositor dispatches and sends; the client reads.
    fn dispatch(&mut self) {
        let dispatched = self.clients.dispatch(&mut self.display, &mut self.desktop);
        if let Err(error) = dispatched {
            panic!("the clients could not be dispatched: {error}");
        }
        for dropped in self.clients.take_dropped() {
            if let Dropped::Failed { cause, .. } = dropped {
                panic!("a handler failed: {cause}");
            }
        }
        let _flushed = self.display.flush_clients();
        let _callbacks = self.desktop.take_callbacks();
        let _said = self.desktop.take_said();
        self.client.hear();
    }

    /// What the client queued, sent whole: while its socket takes no more,
    /// the compositor dispatches. A client the compositor ended takes
    /// nothing.
    fn send(&mut self) {
        let pending = std::mem::take(&mut self.client.pending);
        let mut at = 0;
        while let Some(rest) = pending.get(at..).filter(|rest| !rest.is_empty()) {
            match self.client.socket.write(rest) {
                Ok(written) => at += written,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => self.dispatch(),
                Err(_) => return,
            }
        }
    }

    /// A request, `bytes`, sent with `files` beside it, what was queued
    /// before it first, and the files with its first bytes.
    fn send_with(&mut self, bytes: &[u8], files: &[OwnedFd]) {
        self.send();
        let borrowed: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
        loop {
            match atomos_syscall::net::sendmsg(
                &self.client.socket,
                bytes,
                &borrowed,
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
            ) {
                Ok(sent) => {
                    self.client.pending = bytes[sent..].to_vec();
                    self.send();
                    return;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => self.dispatch(),
                Err(_) => return,
            }
        }
    }

    /// The client hangs up: nothing of its own stays on the screen.
    fn hang_up(&mut self) {
        self.send();
        drop(std::mem::replace(&mut self.client, Client::connecting()));
        // Its hang-up read, and its objects destroyed.
        self.turn();
        self.turn();
        assert_eq!(
            self.clients.len(),
            0,
            "a client that hung up is still served"
        );
        assert!(
            self.desktop.windows().is_empty(),
            "a client that hung up left a window"
        );
    }

    /// One run of instructions.
    fn drive(&mut self, data: &[u8]) {
        let mut input = Input(data);
        while let Some(instruction) = input.byte() {
            match instruction & 3 {
                0 => self.request(instruction, &mut input),
                1 => self.turn(),
                2 => self.bind(&mut input),
                _ => {
                    self.hang_up();
                    self.connect((instruction & 4 != 0).then_some(ShellRole::InputMethod));
                }
            }
        }
        self.hang_up();
    }

    /// A global bound, as the input chooses it.
    fn bind(&mut self, input: &mut Input<'_>) {
        let choice = usize::from(input.byte().unwrap_or(0));
        let Some((name, interface, version)) = self
            .client
            .globals
            .get(choice % self.client.globals.len().max(1))
            .cloned()
        else {
            return;
        };
        let Some(typed) = bindable(&interface) else {
            return;
        };
        let asked = u32::from(input.byte().unwrap_or(0)) % version.max(1) + 1;
        let id = self.client.next;
        self.client.next += 1;
        self.client
            .pending
            .extend(wire::bind(REGISTRY, name, &interface, asked, id));
        self.client.held.push((id, typed));
    }

    /// A request of an object the client holds, as the input makes it,
    /// and as `instruction`'s upper bits make it wrong.
    fn request(&mut self, instruction: u8, input: &mut Input<'_>) {
        let mangling = Mangling::of(instruction);
        if mangling == Mangling::Raw {
            let count = input.byte().unwrap_or(0) % 64;
            let raw: Vec<u8> = (0..count).map(|_| input.byte().unwrap_or(0)).collect();
            self.client.pending.extend(raw);
            return;
        }
        let choice = usize::from(input.byte().unwrap_or(0));
        let Some(&(object, interface)) =
            self.client.held.get(choice % self.client.held.len().max(1))
        else {
            return;
        };
        if interface.requests.is_empty() {
            return;
        }
        let opcode = usize::from(input.byte().unwrap_or(0)) % interface.requests.len();
        let request = &interface.requests[opcode];
        // The registry's bind names its interface itself.
        if std::ptr::eq(interface, &WL_REGISTRY) {
            self.bind(input);
            return;
        }
        let mut words = Vec::new();
        let mut files = Vec::new();
        let mut made = None;
        // Where the first string's or array's length is.
        let mut length = None;
        for argument in request.signature {
            match argument {
                ArgumentType::Int | ArgumentType::Uint | ArgumentType::Fixed => {
                    words.push(self.client.number(object, input));
                }
                ArgumentType::Str(allow) => {
                    let count = input.byte().unwrap_or(0);
                    length.get_or_insert(words.len());
                    if count == 0 && *allow == AllowNull::Yes {
                        words.push(0);
                    } else {
                        let text: Vec<u8> = (0..count % 48)
                            .map(|_| input.byte().unwrap_or(b'a').max(1))
                            .collect();
                        words.extend(wire::string(&text));
                    }
                }
                ArgumentType::Array => {
                    let count = usize::from(input.byte().unwrap_or(0) % 64);
                    let mut bytes: Vec<u8> =
                        (0..count).map(|_| input.byte().unwrap_or(0)).collect();
                    length.get_or_insert(words.len());
                    words.push(u32::try_from(count).expect("a short array"));
                    bytes.resize(count.div_ceil(4) * 4, 0);
                    words.extend(
                        bytes
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|word| u32::from_ne_bytes(*word)),
                    );
                }
                ArgumentType::Object(_) => {
                    let choice = usize::from(input.byte().unwrap_or(0));
                    words.push(match choice {
                        0 => 0,
                        _ => self
                            .client
                            .held
                            .get((choice - 1) % self.client.held.len().max(1))
                            .map_or(0, |(id, _)| *id),
                    });
                }
                ArgumentType::NewId => {
                    let skipped = match mangling {
                        Mangling::Id => 1 + u32::from(input.byte().unwrap_or(0)),
                        _ => 0,
                    };
                    let id = self.client.next + skipped;
                    self.client.next = id + 1;
                    words.push(id);
                    made = request.child_interface.map(|child| (id, child));
                }
                ArgumentType::Fd => files.push(memory(input)),
            }
        }
        if mangling == Mangling::Length
            && let Some(at) = length
        {
            words[at] = self.client.number(object, input);
        }
        let opcode = u16::try_from(opcode).expect("a small opcode");
        let mut bytes = wire::message(object, opcode, &words);
        if mangling == Mangling::Size {
            let size = u32::from(input.byte().unwrap_or(0));
            bytes.splice(4..8, ((size << 16) | u32::from(opcode)).to_ne_bytes());
        }
        if files.is_empty() || instruction & 0x20 != 0 {
            self.client.pending.extend(bytes);
        } else {
            self.send_with(&bytes, &files);
        }
        if request.is_destructor {
            self.client.held.retain(|(id, _)| *id != object);
        }
        self.client.held.extend(made);
    }
}

/// How a request is made wrong: bits 2 to 4 of its instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mangling {
    /// Not at all.
    None,
    /// Bytes sent in its place.
    Raw,
    /// Its size word replaced.
    Size,
    /// Its first string's or array's length replaced.
    Length,
    /// Its new object's id past the next.
    Id,
}

impl Mangling {
    /// What `instruction` says.
    const fn of(instruction: u8) -> Self {
        match (instruction >> 2) & 7 {
            4 => Self::Raw,
            5 => Self::Size,
            6 => Self::Length,
            7 => Self::Id,
            _ => Self::None,
        }
    }
}

impl Client {
    /// A client not yet connected: its socket a pair's end nobody reads.
    fn connecting() -> Self {
        let (socket, _) = UnixStream::pair().expect("a socket pair");
        Self {
            socket,
            held: vec![(1, &WL_DISPLAY)],
            next: 2,
            globals: Vec::new(),
            last: HashMap::new(),
            pending: Vec::new(),
        }
    }

    /// What the compositor sent, read: the globals announced, the first
    /// word of the last event of each object.
    fn hear(&mut self) {
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 4096];
        while let Ok(read @ 1..) = self.socket.read(&mut buffer) {
            bytes.extend_from_slice(&buffer[..read]);
        }
        let events = wire::events(&bytes);
        for event in &events {
            if let Some(first) = event.words.first() {
                self.last.insert(event.object, *first);
            }
        }
        self.globals.extend(wire::globals(&events, REGISTRY));
    }

    /// A number argument of a request of `object`.
    fn number(&self, object: u32, input: &mut Input<'_>) -> u32 {
        let byte = input.byte().unwrap_or(0);
        match byte {
            0..0x80 => (i32::from(byte) - 32).cast_unsigned(),
            0x80..0xc0 => match usize::from(byte - 0x80) % EDGES.len() {
                0 => self.last.get(&object).copied().unwrap_or(0),
                edge => EDGES[edge],
            },
            _ => u32::from_ne_bytes([
                input.byte().unwrap_or(0),
                input.byte().unwrap_or(0),
                input.byte().unwrap_or(0),
                input.byte().unwrap_or(0),
            ]),
        }
    }
}

/// A memory file of the size the input says, sealed against shrinking
/// where it says so.
fn memory(input: &mut Input<'_>) -> OwnedFd {
    let size = u16::from_le_bytes([input.byte().unwrap_or(0), input.byte().unwrap_or(0)]);
    let sealed = input.byte().unwrap_or(0) & 1 == 1;
    let file = atomos_syscall::fs::memfd_create(
        "drive_compositor",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )
    .expect("a memory file");
    let file = std::fs::File::from(file);
    file.set_len(u64::from(size) * 64).expect("its size");
    if sealed {
        atomos_syscall::fs::fcntl_add_seals(&file, SealFlags::SHRINK).expect("sealed");
    }
    OwnedFd::from(file)
}

/// The input, read a byte at a time.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }
}

thread_local! {
    /// The pointer's image, read once from the cursor theme: the same for
    /// every input, and never changed by one.
    static POINTER: Option<cursor::Image> = cursor::load().ok();
}

/// One run, against a compositor of its own.
fn exercise(data: &[u8]) {
    POINTER.with(|pointer| Driven::new(pointer.as_ref()).drive(data));
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("drive_compositor: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
