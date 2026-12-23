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
//! compositor **no window of its own**. After every dispatch the desktop's
//! own invariants hold: **a window plays a part of the shell exactly where
//! its connection was inserted in a role that plays it** (the rulebook's
//! R22.34: a part by insertion, never by what a client says); **the focus is
//! on one window the desktop holds, or none**; **every window shown has
//! a number of its own**, by which `atomos_shell_v1` names it; and **every
//! surface of a mapped window, popup or layer surface has a role**: the
//! root its own, each beneath it a subsurface's. What the desktop changed
//! is told to the shell's components after each dispatch, as the session
//! tells it (`Desktop::tell_shell`), so that the protocol's own server --
//! `atomos_shell_v1` bound by a component -- is driven with the windows'
//! changes as well as with its requests.
//!
//! And **a protocol error on `atomos_shell_v1` is the one its specification
//! names, for a request it names**: `invalid_value`, after a `set_overview`
//! above 1 or an area of a negative size -- and such a request ends its
//! client, while every other request of it, whatever its numbers, is
//! obeyed or ignored. `wayland-backend` posts its
//! own refusals on `wl_display`, so an error on the shell's object is its
//! handler's. Where the client sent bytes that may frame a request it did
//! not make -- raw bytes, a size word replaced -- the error is not judged.
//!
//! The input is a run of instructions, each a byte and what it takes:
//!
//! | Low two bits | Instruction | Takes |
//! | --- | --- | --- |
//! | 0 | a request | a byte choosing the object among those held, a byte choosing the opcode, then each argument |
//! | 1 | the compositor dispatches, sends what it has, and the client reads it | |
//! | 2 | a global bound | a byte choosing it among those announced, a byte its version |
//! | 3 | the client hangs up, and a new one connects, served as bits 2 to 4 choose among [`ROLES`]: of the public socket, or in a role whose privileged globals it sees besides the public ones -- the input method, the top bar, the overview, the switcher, notifications, the lock screen, the greeter | |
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

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_compositor::cursor;
use atomos_compositor::desktop::{Desktop, ShellSurface};
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_syscall::net::SendFlags;
use atomos_testkit::wire;
use atomos_wayland::access::ClientAccess;
use atomos_wayland::clients::{Clients, Dropped};
use atomos_wayland::compositor::{self, Role};
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland_protocols::atomos_shell::server::atomos_shell_v1::{self, AtomosShellV1};
use atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_manager_v1::ExtSessionLockManagerV1;
use atomos_wayland_protocols::input_method::server::zwp_input_method_manager_v2::ZwpInputMethodManagerV2;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_protocols::wayland::server::{
    wl_compositor::WlCompositor, wl_data_device_manager::WlDataDeviceManager, wl_output::WlOutput,
    wl_seat::WlSeat, wl_shm::WlShm, wl_subcompositor::WlSubcompositor,
};
use atomos_wayland_protocols::wlr_layer_shell::server::zwlr_layer_shell_v1::ZwlrLayerShellV1;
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
        XdgWmBase::interface(),
        ZwpTextInputManagerV3::interface(),
        ZwpInputMethodManagerV2::interface(),
        ZwpVirtualKeyboardManagerV1::interface(),
        ZwlrLayerShellV1::interface(),
        ExtSessionLockManagerV1::interface(),
        AtomosShellV1::interface(),
    ]
    .into_iter()
    .find(|interface| interface.name == name)
}

/// How a client connects, by bits 2 to 4 of its instruction: of the public
/// socket, or in a role whose privileged globals it is shown (the
/// launcher's security contexts are `drive_security_context`'s).
const ROLES: [Option<ShellRole>; 8] = [
    None,
    Some(ShellRole::InputMethod),
    Some(ShellRole::Panel),
    Some(ShellRole::Overview),
    Some(ShellRole::Switcher),
    Some(ShellRole::Notifications),
    Some(ShellRole::Lock),
    Some(ShellRole::Greeter),
];

/// The compositor, and the client the run drives.
struct Driven {
    display: Display<Desktop>,
    desktop: Desktop,
    clients: Clients,
    client: Client,
    /// The role the client of the run was inserted in, `None` for the
    /// public socket's.
    role: Option<ShellRole>,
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
    /// Whether it sent bytes that may frame a request it did not make:
    /// raw bytes, or a request whose size word was replaced.
    unframed: bool,
    /// Its `atomos_shell_v1` objects it sent a request their
    /// specification refuses.
    refusable: HashSet<u32>,
    /// The protocol error the compositor ended it with, if it did: the
    /// object's id and the error's code.
    error: Option<(u32, u32)>,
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
            role: None,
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
        self.role = role;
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
        self.desktop.tell_shell();
        let _flushed = self.display.flush_clients();
        let _callbacks = self.desktop.take_callbacks();
        let _said = self.desktop.take_said();
        self.client.hear();
        self.hold_invariants();
        self.hold_the_shell_s_errors();
    }

    /// The desktop's invariants, whatever was asked of it.
    fn hold_invariants(&self) {
        let windows = self.desktop.windows();
        // A part of the shell by insertion alone: every window is the
        // client's of the run, which was inserted in `self.role` (a client
        // that hung up left none), and plays its role's part, as the brief's
        // one-to-one table has it, whatever the client asked for.
        let part = match self.role {
            Some(ShellRole::Panel) => Some(ShellSurface::Panel),
            Some(ShellRole::Overview) => Some(ShellSurface::Overview),
            Some(ShellRole::Switcher) => Some(ShellSurface::Switcher),
            Some(ShellRole::Notifications) => Some(ShellSurface::Notifications),
            Some(
                ShellRole::Lock | ShellRole::Greeter | ShellRole::Launcher | ShellRole::InputMethod,
            )
            | None => None,
        };
        for window in windows {
            assert_eq!(
                window.part, part,
                "a window plays a part its connection was not inserted for"
            );
        }
        if let Some(active) = self.desktop.active() {
            assert!(
                windows
                    .iter()
                    .any(|window| window.toplevel.wl_surface().id() == *active),
                "the focus is on a window the desktop does not hold"
            );
        }
        let mut numbers: Vec<u32> = windows
            .iter()
            .filter(|window| window.location.is_some())
            .map(|window| window.number.0)
            .collect();
        assert!(
            !numbers.contains(&0),
            "a window shown has no number for the shell"
        );
        numbers.sort_unstable();
        let shown = numbers.len();
        numbers.dedup();
        assert_eq!(numbers.len(), shown, "two windows shown hold one number");
        // Every surface drawn of what is mapped has a role: the root its
        // own, every one beneath it a subsurface's.
        let roots = windows
            .iter()
            .filter(|window| window.toplevel.is_mapped())
            .map(|window| (window.toplevel.wl_surface(), Role::XdgToplevel))
            .chain(
                self.desktop
                    .popups()
                    .iter()
                    .filter(|popup| popup.popup.is_mapped())
                    .map(|popup| (popup.popup.wl_surface(), Role::XdgPopup)),
            )
            .chain(
                self.desktop
                    .layer_surfaces()
                    .iter()
                    .filter(|layer| layer.is_mapped())
                    .map(|layer| (layer.wl_surface(), Role::LayerSurface)),
            );
        for (root, role) in roots {
            for (surface, _) in compositor::surface_tree(root) {
                let expected = if surface == *root {
                    role
                } else {
                    Role::Subsurface
                };
                assert_eq!(
                    compositor::role(&surface),
                    Some(expected),
                    "a surface drawn has not the role it is drawn in"
                );
            }
        }
    }

    /// A request `atomos_shell_v1`'s specification refuses ends the client
    /// that made it: where the client made one, and sent nothing that may
    /// frame a request it did not make, it was ended by a protocol error.
    fn hold_the_shell_s_refusals(&self) {
        if self.client.unframed || self.client.refusable.is_empty() {
            return;
        }
        assert!(
            self.client.error.is_some(),
            "atomos_shell_v1 obeyed a request its specification refuses"
        );
    }

    /// A protocol error on `atomos_shell_v1` is `invalid_value`, after a
    /// request its specification refuses: the backend posts its own
    /// refusals on `wl_display`, so an error on the shell's object is its
    /// handler's.
    fn hold_the_shell_s_errors(&self) {
        let Some((object, code)) = self.client.error else {
            return;
        };
        let shell = self.client.held.iter().any(|(id, interface)| {
            *id == object && interface.name == AtomosShellV1::interface().name
        });
        if !shell || self.client.unframed {
            return;
        }
        assert_eq!(
            code,
            u32::from(atomos_shell_v1::Error::InvalidValue),
            "atomos_shell_v1 ended a component with an error its specification does not name"
        );
        assert!(
            self.client.refusable.contains(&object),
            "atomos_shell_v1 ended a component that made no request its specification refuses"
        );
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

    /// The client hangs up: nothing of its own stays on the screen. Before
    /// it does, what it sent is dispatched, and a request of it the shell's
    /// specification refuses has ended it.
    fn hang_up(&mut self) {
        self.turn();
        self.hold_the_shell_s_refusals();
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
                    self.connect(ROLES[usize::from((instruction >> 2) & 7)]);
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
        // The version's byte is taken whether or not the global is bound,
        // so that what follows reads the same.
        let asked = u32::from(input.byte().unwrap_or(0)) % version.max(1) + 1;
        let Some(typed) = bindable(&interface) else {
            return;
        };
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
            self.client.unframed |= !raw.is_empty();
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
            let framed = u32::try_from(bytes.len()).expect("a short request");
            bytes.splice(4..8, ((size << 16) | u32::from(opcode)).to_ne_bytes());
            self.client.unframed |= size != framed;
        }
        if interface.name == AtomosShellV1::interface().name
            && refused_by_the_shell(request, &words)
        {
            self.client.refusable.insert(object);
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

/// Whether `atomos_shell_v1`'s specification refuses `request` with
/// `words`: `set_overview` shown above 1, or `set_overview_areas` with an
/// area -- the windows' or the strip's, each `x, y, width, height` -- of a
/// negative width or height.
fn refused_by_the_shell(request: &MessageDesc, words: &[u32]) -> bool {
    let negative = |at: usize| words.get(at).is_some_and(|word| word.cast_signed() < 0);
    match request.name {
        "set_overview" => words.first().is_some_and(|shown| *shown > 1),
        "set_overview_areas" => [2, 3, 6, 7].into_iter().any(negative),
        _ => false,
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
            unframed: false,
            refusable: HashSet::new(),
            error: None,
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
            // `wl_display.error`: the object, the code, the message.
            if event.object == 1
                && event.opcode == 0
                && let [object, code, ..] = event.words[..]
            {
                self.error = Some((object, code));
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
