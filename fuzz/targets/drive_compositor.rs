// SPDX-License-Identifier: GPL-3.0-or-later

//! A client of the compositor, driven by the input (§7: every parser
//! boundary; roadmap M22.8): every request it makes goes through the
//! protocol's decoder -- `atomos_wayland_server`'s wire reader -- and then the
//! compositor's own handlers, as one dispatched client among others
//! (`atomos_wayland::clients`). The requests are made from the interfaces'
//! own signatures, so that every global the compositor serves is reached
//! with arguments of the right kinds and the right objects, and with the
//! wrong ones as often: a request is made of any object the client holds,
//! any opcode, and arguments the input chooses -- small numbers, the ends
//! of `i32`, the last serial the compositor sent the object, objects of
//! any interface, strings, arrays, and memory files of any size beside a
//! request that takes one. Every global the compositor announces is bound
//! -- the text input's for every client -- but two: the launcher's security
//! contexts are `drive_security_context`'s, and `zwp_linux_dmabuf_v1`, whose
//! importer is the renderer's, is `drive_linux_dmabuf`'s, against the
//! harness's stand-in importer whose verdict is the input's (no seam in the
//! compositor's own, the coordinator's word of 2027-01-01). The client is
//! any program the person runs, and every app, which a sandbox does not make
//! honest. A seed of `wl_display.sync`s at ever new ids, the compositor
//! dispatching after every fifty, meets the display's bound of ids
//! (`atomos_wayland_harness::wire::IDS`) and ends the client with
//! `wl_display.no_memory` (archreview-r168-2).
//!
//! What must hold, whatever the input: **no handler panics** (each is caught
//! at the client's boundary, which keeps a session alive, but every one is a
//! defect: under AFL its panic hook aborts at the panic itself, and run from
//! stdin the target panics on the failure the clients said), the backend
//! never fails in itself, and a client that hangs up leaves the compositor
//! **no window of its own and no descriptor**: the process's own table
//! (`/proc/self/fd`, never the machine's) is back where it stood before the
//! client came, its pools' files, pipes and sockets gone with it. After every
//! dispatch the compositor holds **at most a client's bound of descriptors**
//! for it (`atomos_wayland_server::bounds`' `DESCRIPTORS`, and the
//! `OUTGOING_DESCRIPTORS` of its own queued for it), read from the same
//! table, and the desktop's own invariants hold: **a window plays a part of
//! the shell exactly where its connection was inserted in a role that plays
//! it** (the rulebook's R22.34: a part by insertion, never by what a client
//! says); **the focus is on one window the desktop holds, or none**; **every
//! window shown has a number of its own**, by which `atomos_desktop_shell_v1`
//! names it; and **every surface of a mapped window or popup has a role**:
//! the root its own, each beneath it a subsurface's. What the desktop changed
//! is told to the shell's components after each dispatch, as the session
//! tells it (`Desktop::tell_shell`: a piece where the connection has room),
//! so that the protocol's own server -- `atomos_desktop_shell_v1` bound by a
//! component -- is driven with the windows' changes as well as with its
//! requests.
//!
//! And **a protocol error on `atomos_desktop_shell_v1` is the one its specification
//! names, for a request it names**: `invalid_value`, after a `set_overview`
//! above 1 or an area of a negative size, `unpermitted`, after a choice of
//! the close dialog asked by another component, and `role`, after a
//! caption of one surface twice or of a surface that plays another part
//! -- and such a request ends its client, while every other request of
//! it, whatever its numbers, is obeyed or ignored. Which part a surface
//! plays the target does not follow, so every `set_caption` may be
//! refused, and `role` is judged only once one was sent. The server's side
//! of the wire posts its own refusals on `wl_display`, so an error on the
//! shell's object is its handler's. Where the client sent bytes that may frame a request it did
//! not make -- raw bytes, a size word replaced -- the error is not judged.
//!
//! A request is judged so only where the wire's decoder reads it, and the
//! target says where that is from the wire format itself ([`Framing`]): a
//! message's size word bounds its arguments, and a decoder reads messages
//! in order, each with the descriptors it takes. A message the wire
//! refuses -- an argument that runs past its own frame (a string's or
//! array's length larger than what is left of it, a number where nothing
//! is left), a string not ended by its one nul or not UTF-8, a null where
//! the protocol allows none -- **ends its client**, told `wl_display.error`
//! `invalid_method` at the turn that read it, as libwayland ends it, and
//! nothing behind it is read; so does a message whose descriptors never
//! came, once the decoder reaches it with none left. wayland-backend 0.3.17
//! waited at the first two kinds, the first for good (the porting record's
//! D-1, found by this target on 2026-12-23, closed by the adopted backend
//! of roadmap M22.5). A request sent behind one is not judged. Behind raw
//! bytes or a replaced size word the decoder's place is not known, and
//! nothing is judged.
//!
//! The input is a run of instructions, each a byte and what it takes:
//!
//! | Low two bits | Instruction | Takes |
//! | --- | --- | --- |
//! | 0 | a request | a byte choosing the object among those held, a byte choosing the opcode, then each argument |
//! | 1 | the compositor dispatches, sends what it has, and the client reads it | |
//! | 2 | a global bound | a byte choosing it among those announced, a byte its version |
//! | 3 | the client hangs up, and a new one connects, served as bits 2 to 5 choose among [`ROLES`], counted round: of the public socket, or in a role whose privileged globals it sees besides the public ones -- the clipboard history, the top bar, the overview, the switcher, notifications, the lock screen, the greeter, the close dialog, the launcher -- or in the protected dialog's, whose windows the compositor places above everything (roadmap M22.227) | |
//!
//! A request's upper bits make it wrong where the wire's decoder must
//! refuse it -- the wire's malformed, missing-descriptor, short-size and
//! unaligned-size paths -- rather than where a handler must:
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
//! it was three quarters of an input's time, measured: 0.72 ms of 1 ms in
//! the instrumented build. A request is never cut where the input
//! does not cut it: what the socket does not take yet waits while the
//! compositor dispatches, as a client's library waits for its socket. The
//! wire is `atomos_testkit::wire`'s, the tests' hostile clients'.
//!
//! The target ran 2,102 executions a second on one core, stability 93.6 %,
//! measured 2026-12-21 over five minutes, before it reached the text
//! input's, the input method's and the virtual keyboard's globals
//! (2026-12-22), and not measured again since; those runs found the null
//! string F-16 of the compositor's porting record
//! (`docs/desktop/ports/compositor.md`), closed since the requests are
//! parsed by the checked-in code of atomos's adopted scanner (roadmap
//! M22.74), which refuses it and disconnects the client.
//!
//! Its seeds are every global bound by an ordinary client, a window shown
//! with a buffer, the same with a subsurface (these written again
//! 2026-12-23: three globals added before `xdg_wm_base` had shifted every
//! index, and a global that cannot be bound had left its version's byte to
//! be read as the next instruction -- which no longer happens), the window's
//! requests made by the launcher's connection, which is announced its own
//! globals (2027-01-01), the switcher's component asking what the
//! specification refuses -- an overview of 5, an area of width -1 -- and
//! what it must be obeyed or ignored in -- a workspace that is gone, a
//! window moved to one, a window that does not exist raised and closed, an
//! app activated, the overview opened and left, valid areas --, the
//! clipboard's and the primary selection's sources, devices and selections
//! and a drag started (2026-12-23; the target presses no key and no button,
//! so each selection and drag is refused; the offers' paths are
//! `drive_selections`' and the protocol tests'), a data source offered one
//! mime type past its bound, a client that hangs up at once, one of each
//! malformed frame, and a refused shell request behind each message the wire
//! refuses -- behind a length past its frame (line J's crash, 2026-12-23),
//! and behind a file left out that a later request's file stands in for --
//! and two behind raw bytes, where the decoder's place is not known (the
//! block's first campaign, which the oracle's first form called crashes).
//!
//! Checksums: none.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_compositor::cursor;
use atomos_compositor::desktop::{Desktop, ShellSurface};
use atomos_compositor::input::keyboard::Keyboard;
use atomos_compositor::input::layout::Layout;
use atomos_display_scale::Scale;
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_syscall::net::SendFlags;
use atomos_testkit::wire;
use atomos_wayland::access::ClientAccess;
use atomos_wayland::clients::{Clients, Dropped};
use atomos_wayland::compositor::{self, Role};
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_keys::server::atomos_keys_v1::AtomosKeysV1;
use atomos_wayland_protocols::desktop_shell::server::atomos_desktop_shell_v1::{
    self, AtomosDesktopShellV1,
};
use atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_manager_v1::ExtSessionLockManagerV1;
use atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::wayland::server::{
    wl_compositor::WlCompositor, wl_data_device_manager::WlDataDeviceManager, wl_output::WlOutput,
    wl_seat::WlSeat, wl_shm::WlShm, wl_subcompositor::WlSubcompositor,
};
use atomos_wayland_protocols::xdg_dialog::server::xdg_wm_dialog_v1::XdgWmDialogV1;
use atomos_wayland_protocols::xdg_session_management::server::xdg_session_manager_v1::XdgSessionManagerV1;
use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase;
use atomos_wayland_protocols::xdg_toplevel_tag::server::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1;
use atomos_wayland_server::bounds::{DESCRIPTORS, OUTGOING_DESCRIPTORS};
use atomos_wayland_server::protocol::{AllowNull, ArgumentType, Interface, MessageDesc};
use atomos_wayland_server::{Display, Resource as _};

/// The registry's id on every connection: the client asks for it first.
const REGISTRY: u32 = 2;

/// How many dispatches one turn makes at most while the client is ready:
/// a socket's buffer of reads of `atomos_wayland_server::bounds::INCOMING_BYTES`
/// each, and more.
const MOST_DISPATCHES: usize = 1024;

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
        XdgToplevelTagManagerV1::interface(),
        XdgSessionManagerV1::interface(),
        XdgWmDialogV1::interface(),
        ZwpTextInputManagerV3::interface(),
        ExtSessionLockManagerV1::interface(),
        AtomosDesktopShellV1::interface(),
        AtomosKeysV1::interface(),
    ]
    .into_iter()
    .find(|interface| interface.name == name)
}

/// How a client connects, by bits 2 to 5 of its instruction, counted
/// round the table: of the public socket, or in each privileged role of
/// `access` -- the launcher last, added after the others so that every
/// kept seed keeps the role it connects in -- each shown its role's
/// privileged globals (the launcher's security contexts are
/// `drive_security_context`'s, the clipboard history's data-control and
/// history `drive_data_control`'s: announced to it here, and not bound),
/// and the protected dialog's served as the login daemon's connection is
/// (the target inserts it as the session inserts such a connection). A
/// role added to `access` stops the build at [`Driven::hold_invariants`]'s
/// match until it is judged; one added to [`ShellRole::ALL`] too -- a list
/// kept by hand, which nothing holds to the enumeration -- stops it at
/// [`connects_every_role`] until it stands here once.
const ROLES: [Option<ShellRole>; 11] = [
    None,
    Some(ShellRole::ClipboardHistory),
    Some(ShellRole::Panel),
    Some(ShellRole::Overview),
    Some(ShellRole::Switcher),
    Some(ShellRole::Notifications),
    Some(ShellRole::Lock),
    Some(ShellRole::Greeter),
    Some(ShellRole::CloseDialog),
    Some(ShellRole::Prompt),
    Some(ShellRole::Launcher),
];

/// Whether [`ROLES`] holds the public socket first and then every role of
/// `access` ([`ShellRole::ALL`]) once: as many places as roles, and each
/// role found in one, so none twice.
const fn connects_every_role() -> bool {
    if ROLES.len() != ShellRole::ALL.len() + 1 || ROLES[0].is_some() {
        return false;
    }
    let mut role = 0;
    while role < ShellRole::ALL.len() {
        let mut found = false;
        let mut at = 1;
        while at < ROLES.len() {
            if let Some(held) = ROLES[at]
                && held as u8 == ShellRole::ALL[role] as u8
            {
                found = true;
            }
            at += 1;
        }
        if !found {
            return false;
        }
        role += 1;
    }
    true
}

const _: () = assert!(
    connects_every_role(),
    "a role of access that drive_compositor never connects in"
);

/// The compositor, and the client the run drives.
struct Driven {
    display: Display<Desktop>,
    desktop: Desktop,
    clients: Clients,
    client: Client,
    /// The role the client of the run was inserted in, `None` for the
    /// public socket's.
    role: Option<ShellRole>,
    /// The descriptors the process had open with the compositor made and
    /// no client connected: what it is back at once each client is gone.
    baseline: usize,
    /// The files of the request being sent, which the target holds while
    /// the compositor dispatches.
    in_flight: usize,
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
    last: BTreeMap<u32, u32>,
    /// What it has to send and has not yet.
    pending: Vec<u8>,
    /// Whether it sent bytes that may frame a request it did not make:
    /// raw bytes, or a request whose size word was replaced.
    unframed: bool,
    /// Where the wire's decoder stands in what it sent.
    decoding: Decoding,
    /// Whether the compositor closed its connection: the end of the file
    /// read, or the connection reset, as the kernel tells a peer that was
    /// closed before it read all that was sent. A client ended takes its
    /// windows with it, whatever held its decoder.
    closed: bool,
    /// The protocol error the compositor ended it with, if it did: the
    /// object's id and the error's code.
    error: Option<(u32, u32)>,
    /// Whether it sent `atomos_desktop_shell_v1.set_caption`, which alone may be
    /// refused with `role`.
    captioned: bool,
}

/// `text` as the wire carries it: the target's own names, none holding a
/// NUL.
fn carried(text: &str) -> WireString {
    WireString::new(text).expect("a name the wire carries")
}

impl Driven {
    /// A compositor whose pointer shows `pointer` and whose keys are read by
    /// `keyboard`, and a client connected: its display keeps the fuzz
    /// drivers' bound of ids for a client, which a seed of fresh ids meets,
    /// in place of the session's.
    fn new(pointer: Option<&cursor::Theme>, keyboard: &Keyboard) -> Self {
        let display =
            Display::<Desktop>::new(atomos_wayland_harness::wire::IDS).expect("a display");
        let output = Output::new(
            Identity {
                name: carried("FUZZ-1"),
                description: carried("the fuzzer's screen"),
                make: carried("atomos"),
                model: carried("fuzz"),
                size_millimetres: Size::default(),
            },
            State {
                mode: Mode {
                    size: Size::new(1280, 800),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: Scale::ONE,
                location: Point::default(),
            },
        );
        let keymap = KeymapFile::new("xkb_keymap { the fuzzer's };").expect("a keymap");
        let desktop = Desktop::new(
            &display.handle(),
            vec![output],
            keymap,
            keyboard.typing(),
            pointer.cloned().ok_or_else(cursor::Error::absent),
        );
        let clients = Clients::new().expect("the waker's epoll instance");
        let mut driven = Self {
            display,
            desktop,
            clients,
            // The first client's socket, made by `connecting`, is not yet
            // the compositor's: it is counted as the client's below.
            client: Client::connecting(),
            role: None,
            baseline: 0,
            in_flight: 0,
        };
        driven.baseline = open_descriptors() - 1;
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

    /// The compositor dispatches and sends, the client reads -- again
    /// while the client is ready, as the compositor's loop turns: one
    /// dispatch reads it once (`atomos_wayland_server::bounds::READS`).
    fn dispatch(&mut self) {
        for _ in 0..MOST_DISPATCHES {
            self.dispatch_once();
            match self.display.ready_clients() {
                Ok(ready) if ready.is_empty() => return,
                Ok(_) => {}
                Err(error) => panic!("the clients ready could not be asked: {error}"),
            }
        }
        panic!("a client stayed ready past {MOST_DISPATCHES} dispatches");
    }

    /// One turn of the compositor's loop: it dispatches and sends; the
    /// client reads.
    fn dispatch_once(&mut self) {
        let dispatched = self.clients.dispatch(&mut self.display, &mut self.desktop);
        if let Err(error) = dispatched {
            panic!("the clients could not be dispatched: {error}");
        }
        for dropped in self.clients.take_dropped() {
            if let Dropped::Failed { cause, .. } = dropped {
                panic!("a handler failed: {cause}");
            }
        }
        let handle = self.display.handle();
        let clients = &self.clients;
        self.desktop
            .tell_shell(|client| clients.room(&handle, client));
        let _flushed = self.display.flush_clients();
        // A frame of the primary output: what is seen found, the windows'
        // suspension following it, and the callbacks of what is seen taken.
        self.desktop.update_occlusion(0);
        let _callbacks = self.desktop.take_callbacks();
        let _said = self.desktop.take_said();
        self.client.hear();
        self.hold_descriptors();
        self.hold_invariants();
        self.hold_the_shell_s_errors();
    }

    /// The descriptors the compositor holds for its client, read from the
    /// process's own table: at most what a client may have it keep
    /// ([`DESCRIPTORS`]) and its own queued for it ([`OUTGOING_DESCRIPTORS`]),
    /// beside the connection's two ends on its side; the rest of the table
    /// is the compositor's own, the client's socket and the files of the
    /// request being sent (archreview-r38 R38-8, W2-1).
    fn hold_descriptors(&self) {
        let held = open_descriptors()
            .saturating_sub(self.baseline)
            .saturating_sub(1 + self.in_flight);
        assert!(
            held <= DESCRIPTORS + OUTGOING_DESCRIPTORS + 2,
            "the compositor holds {held} descriptors for one client"
        );
    }

    /// The desktop's invariants, whatever was asked of it.
    fn hold_invariants(&self) {
        let windows = self.desktop.windows();
        // A part of the shell by insertion alone: every window is the
        // client's of the run, which was inserted in `self.role` (a client
        // that hung up left none), and plays its role's part, as the brief's
        // one-to-one table has it, whatever the client asked for -- the
        // protected dialog's window that named a parent its badge.
        let part = match self.role {
            Some(ShellRole::Panel) => Some(ShellSurface::Panel),
            Some(ShellRole::Overview) => Some(ShellSurface::Overview),
            Some(ShellRole::Switcher) => Some(ShellSurface::Switcher),
            Some(ShellRole::Notifications) => Some(ShellSurface::Notifications),
            Some(ShellRole::CloseDialog) => Some(ShellSurface::CloseDialog),
            Some(ShellRole::Prompt) => Some(ShellSurface::Prompt),
            Some(
                ShellRole::Lock
                | ShellRole::Greeter
                | ShellRole::Launcher
                | ShellRole::ClipboardHistory,
            )
            | None => None,
        };
        for window in windows {
            let badge =
                part == Some(ShellSurface::Prompt) && window.part == Some(ShellSurface::Badge);
            assert!(
                window.part == part || badge,
                "a window plays a part its connection was not inserted for"
            );
        }
        // A question is shown only of the protected dialog's connection.
        assert!(
            !self.desktop.is_prompting() || self.role == Some(ShellRole::Prompt),
            "a question shown of a connection not in the Prompt role"
        );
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

    /// A request `atomos_desktop_shell_v1`'s specification refuses ends the client
    /// that made it: where the client made one the decoder read, and sent
    /// nothing that may frame a request it did not make, it was ended by a
    /// protocol error. A message the wire refuses, read -- or one whose
    /// descriptors never came -- ended its client, which is no longer
    /// served.
    fn hold_the_shell_s_refusals(&self) {
        if self.client.unframed {
            return;
        }
        if self.client.decoding.refused_read() {
            assert_eq!(
                self.clients.len(),
                0,
                "a message the wire refuses did not end its client"
            );
            assert!(
                self.client.closed,
                "a client the wire refused was not shut at the turn that read it"
            );
        }
        if self.client.decoding.refusable_read().next().is_some() {
            assert!(
                self.client.error.is_some(),
                "atomos_desktop_shell_v1 obeyed a request its specification refuses"
            );
        }
    }

    /// A protocol error on `atomos_desktop_shell_v1` is the one its specification
    /// names for a request it refuses, after that request: the backend
    /// posts its own refusals on `wl_display`, so an error on the shell's
    /// object is its handler's.
    fn hold_the_shell_s_errors(&self) {
        let Some((object, code)) = self.client.error else {
            return;
        };
        let shell = self.client.held.iter().any(|(id, interface)| {
            *id == object && interface.name == AtomosDesktopShellV1::interface().name
        });
        if !shell || self.client.unframed {
            return;
        }
        assert!(
            (self.client.captioned && code == u32::from(atomos_desktop_shell_v1::Error::Role))
                || self
                    .client
                    .decoding
                    .refusable_read()
                    .any(|refusable| refusable == (object, code)),
            "atomos_desktop_shell_v1 ended a component with an error its specification does not \
             name for a request it made"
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
        // The files are open already: a dispatch the send before waits on
        // counts them as the client's, not as the compositor's.
        self.in_flight = files.len();
        self.send();
        self.send_held(bytes, files);
        self.in_flight = 0;
    }

    /// [`Driven::send_with`]'s sending, `files` held by the caller.
    fn send_held(&mut self, bytes: &[u8], files: &[OwnedFd]) {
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
        // And not a descriptor: its pools' files, its pipes and its socket
        // gone with it (W2-1). The next client's socket is the target's,
        // made by `connecting`.
        assert_eq!(
            open_descriptors() - 1,
            self.baseline,
            "a client that hung up left descriptors open"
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
                    self.connect(ROLES[usize::from((instruction >> 2) & 15) % ROLES.len()]);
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
        let left_out = instruction & 0x20 != 0;
        let refusable = (interface.name == AtomosDesktopShellV1::interface().name)
            .then(|| refused_by_the_shell(request, &words, self.role))
            .flatten()
            .map(|code| (object, code));
        self.client.captioned |= interface.name == AtomosDesktopShellV1::interface().name
            && request.name == "set_caption";
        self.client.decoding.next(
            framing(request.signature, &words),
            files.len(),
            if left_out { 0 } else { files.len() },
            refusable,
        );
        if files.is_empty() || left_out {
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

/// What a decoder of the wire makes of a message from its arguments as
/// framed: its size word bounds them, each read in its signature's order
/// -- a number a word, a string or an array a word of its length and as
/// many bytes after, padded to a word -- and a descriptor taken from those
/// that came with it, not from its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// Its arguments read inside its frame.
    Read,
    /// Refused: an argument runs past its frame -- a length larger than
    /// what is left of it, or a number where nothing is left --, or a
    /// string is not ended by its one nul or is not UTF-8, or is null where
    /// the protocol allows none. The decoder ends the client.
    Refused,
}

/// How a decoder frames a message whose arguments are `words`, of
/// `signature`.
fn framing(signature: &[ArgumentType], words: &[u32]) -> Framing {
    let mut at = 0;
    for argument in signature {
        if matches!(argument, ArgumentType::Fd) {
            continue;
        }
        let Some(&word) = words.get(at) else {
            return Framing::Refused;
        };
        at += 1;
        let (ArgumentType::Str(_) | ArgumentType::Array) = argument else {
            continue;
        };
        let length = usize::try_from(word).unwrap_or(usize::MAX);
        let padded = length.div_ceil(4);
        let Some(body) = words.get(at..).and_then(|left| left.get(..padded)) else {
            return Framing::Refused;
        };
        at += padded;
        if let ArgumentType::Str(allow) = argument {
            let bytes: Vec<u8> = body.iter().flat_map(|word| word.to_ne_bytes()).collect();
            let text = &bytes[..length];
            // The generated code reads a string as UTF-8 or refuses it.
            let refused = match text.split_last() {
                None => *allow == AllowNull::No,
                Some((last, rest)) => {
                    *last != 0 || rest.contains(&0) || std::str::from_utf8(rest).is_err()
                }
            };
            if refused {
                return Framing::Refused;
            }
        }
    }
    Framing::Read
}

/// Where the wire's decoder stands in what a client sent: messages are
/// read in order, each with the descriptors that came before it and with
/// it, and none behind the first it refuses.
#[derive(Debug, Default)]
struct Decoding {
    /// The descriptors the messages sent take, all together.
    taken: usize,
    /// The descriptors sent.
    sent: usize,
    /// Whether a message the wire refuses was sent: nothing behind it is
    /// read.
    cut: bool,
    /// Each `atomos_desktop_shell_v1` object a request its specification refuses
    /// was sent to and the error it names, before any cut, and the
    /// descriptors taken up to it.
    refusable: Vec<(u32, u32, usize)>,
}

impl Decoding {
    /// The next message sent: `framing`, taking `taken` descriptors of
    /// which `sent` came with it, `refusable` its object and error where the
    /// shell's specification refuses it.
    fn next(&mut self, framing: Framing, taken: usize, sent: usize, refusable: Option<(u32, u32)>) {
        self.sent += sent;
        self.taken += taken;
        if self.cut {
            return;
        }
        match framing {
            Framing::Read => self
                .refusable
                .extend(refusable.map(|(object, code)| (object, code, self.taken))),
            Framing::Refused => self.cut = true,
        }
    }

    /// Whether the decoder, having read all that was sent, reached a
    /// message it refuses: one the wire refuses, or one whose descriptors
    /// never came, which leaves the decoder without one where it takes
    /// one.
    fn refused_read(&self) -> bool {
        self.cut || self.taken > self.sent
    }

    /// The objects of the refusable requests the decoder reached, and the
    /// errors their specification names.
    fn refusable_read(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.refusable
            .iter()
            .filter(|(_, _, taken)| *taken <= self.sent)
            .map(|(object, code, _)| (*object, *code))
    }
}

/// The error `atomos_desktop_shell_v1`'s specification refuses `request` with
/// `words` from a component in `role` with, where it refuses it:
/// `invalid_value` for `set_overview` shown above 1, or
/// `set_overview_areas` with an area -- the windows', the strip's or the
/// dock's, each `x, y, width, height` -- of a negative width or height;
/// `unpermitted` for a choice of the close dialog asked by any other
/// component.
fn refused_by_the_shell(
    request: &MessageDesc,
    words: &[u32],
    role: Option<ShellRole>,
) -> Option<u32> {
    let negative = |at: usize| words.get(at).is_some_and(|word| word.cast_signed() < 0);
    let invalid = match request.name {
        "set_overview" => words.first().is_some_and(|shown| *shown > 1),
        "set_overview_areas" => [2, 3, 6, 7, 10, 11].into_iter().any(negative),
        "wait_for_window" | "force_quit_window" if role != Some(ShellRole::CloseDialog) => {
            return Some(u32::from(atomos_desktop_shell_v1::Error::Unpermitted));
        }
        _ => false,
    };
    invalid.then(|| u32::from(atomos_desktop_shell_v1::Error::InvalidValue))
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
            last: BTreeMap::new(),
            pending: Vec::new(),
            unframed: false,
            captioned: false,
            decoding: Decoding::default(),
            closed: false,
            error: None,
        }
    }

    /// What the compositor sent, read: the globals announced, the first
    /// word of the last event of each object.
    fn hear(&mut self) {
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            match self.socket.read(&mut buffer) {
                Ok(0) => {
                    self.closed = true;
                    break;
                }
                Ok(read) => bytes.extend_from_slice(&buffer[..read]),
                Err(error) => {
                    self.closed |= error.kind() == std::io::ErrorKind::ConnectionReset;
                    break;
                }
            }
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
#[expect(
    clippy::disallowed_methods,
    reason = "a pool sealed against shrinking alone, as a client seals the memory it keeps drawing into"
)]
fn memory(input: &mut Input<'_>) -> OwnedFd {
    let size = u16::from_le_bytes([input.byte().unwrap_or(0), input.byte().unwrap_or(0)]);
    let sealed = input.byte().unwrap_or(0) & 1 == 1;
    let file = atomos_syscall::fs::memfd_create("drive_compositor", MemfdFlags::ALLOW_SEALING)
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
    static POINTER: Option<cursor::Theme> = cursor::load().ok();
    /// The keyboard the seat's composer reads keys by, compiled once: the
    /// default US layout, no compose table.
    static KEYBOARD: Keyboard = Keyboard::new(&Layout::default()).expect("the US keymap");
}

/// The descriptors the process has open, from its own table.
fn open_descriptors() -> usize {
    atomos_testkit::descriptors::open().expect("the process's own table")
}

/// One run, against a compositor of its own.
fn exercise(data: &[u8]) {
    POINTER.with(|pointer| {
        KEYBOARD.with(|keyboard| Driven::new(pointer.as_ref(), keyboard).drive(data));
    });
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
