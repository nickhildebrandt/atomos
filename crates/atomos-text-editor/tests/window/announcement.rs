// SPDX-License-Identifier: GPL-3.0-or-later

//! A program's process as it joins the test's session bus, and when a test
//! may address it there.
//!
//! The bus lists a connection's unique name as soon as it has answered the
//! connection's `Hello`, but GLib ends the connection's start only once its
//! main thread has read that answer. A call that comes in between is
//! answered by GLib's worker thread on a connection still starting: GLib
//! says `GLib-GIO-CRITICAL **: check_unclosed: assertion 'flags &
//! FLAG_INITIALIZED' failed` and drops the answer, so the caller waits out
//! its timeout (GLib 2.84.4, `gio/gdbusconnection.c`: `distribute_method_call`
//! replies through `g_dbus_connection_send_message_unlocked` without the
//! flag that the start's own `Hello` is sent with). A program found on the
//! bus by its process and called at once is called in that window now and
//! then: the standalone editor so, 27 of 456 runs under load in the flake
//! hunt (measurement 0154), and twice in QA's coverage runs of 2026-12-22
//! (measurement 0183).
//!
//! So a program is addressed by its unique name only once it has said it
//! is there ([`Announcements`]): by a signal it sent, which GLib sends only
//! on a connection whose start has ended -- its actions'
//! `org.gtk.Actions.Changed`, which `GApplication` sends as the program adds
//! its actions after it registered. [`HeldHello`] holds the window open, so
//! that a test shows its program is never called inside it.

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use super::said;

/// The interface whose signal says a program is there.
const ACTIONS: &str = "org.gtk.Actions";

/// The signal `GApplication` sends as the program's actions change.
const CHANGED: &str = "Changed";

/// D-Bus's type of a method call, a message's second byte.
const METHOD_CALL: u8 = 1;

/// D-Bus's type of a method's answer.
const METHOD_RETURN: u8 = 2;

/// The unique names that sent `org.gtk.Actions.Changed` on a connection,
/// each once, in the order they first did, heard from before any program
/// the test starts.
pub(super) struct Announcements {
    /// Who announced.
    senders: Rc<RefCell<Vec<String>>>,
    /// The match on the bus, removed as it is dropped.
    _subscription: gio::SignalSubscription,
}

impl Announcements {
    /// Listens on `connection`, and returns once the bus has its match: a
    /// program started after this is heard from its first signal.
    pub(super) fn heard_on(connection: &gio::DBusConnection) -> Self {
        let senders: Rc<RefCell<Vec<String>>> = Rc::default();
        let heard = senders.clone();
        let subscription = connection.subscribe_to_signal(
            None,
            Some(ACTIONS),
            Some(CHANGED),
            None,
            None,
            gio::DBusSignalFlags::NONE,
            move |signal| {
                let mut heard = heard.borrow_mut();
                if !heard.iter().any(|sender| sender == signal.sender_name) {
                    heard.push(signal.sender_name.to_owned());
                }
            },
        );
        // The bus takes a connection's messages in order: its answer to a
        // call sent after the match says the match is in place.
        connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetId",
                None,
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        Self {
            senders,
            _subscription: subscription,
        }
    }

    /// The first sender that `is_it` says is the program, once one has
    /// announced itself.
    pub(super) fn of(&self, is_it: impl Fn(&str) -> bool) -> Option<String> {
        self.senders
            .borrow()
            .iter()
            .find(|sender| is_it(sender))
            .cloned()
    }
}

/// A relay between one program and the test's session bus that holds back
/// the bus's answer to the program's `Hello`, and passes every later
/// message ahead of it: the window between the bus listing the program and
/// GLib ending its connection's start, held open until
/// [`HeldHello::release`]. A method call that reaches the program in it is
/// counted. It carries bytes, not file descriptors: the program under it
/// passes none on the bus.
pub(super) struct HeldHello {
    /// The directory of the relay's socket, shallow so that the socket's
    /// path fits an address wherever the checkout lies (§5d rule 31).
    _directory: tempfile::TempDir,
    /// The relay's socket, which the program is given as its bus.
    socket: PathBuf,
    /// Where the relay listens.
    listener: UnixListener,
    /// What the relay holds and has seen.
    state: Arc<Mutex<Relayed>>,
    /// The relay's two directions, once the program has connected.
    threads: Vec<JoinHandle<()>>,
    /// The program's side, shut down as the relay is dropped.
    program: Option<UnixStream>,
}

/// What a [`HeldHello`] holds and has seen.
#[derive(Default)]
struct Relayed {
    /// The program's side, where the bus's messages are written.
    program: Option<UnixStream>,
    /// The type of the bus's first message after the authentication,
    /// which is the answer to `Hello` (a method's answer) where the bus
    /// keeps the protocol's order.
    first: Option<u8>,
    /// The bus's answer to `Hello`, until it is released.
    held: Option<Vec<u8>>,
    /// The unique name that answer gives the program.
    name: Option<String>,
    /// Whether the answer was released.
    released: bool,
    /// The method calls passed to the program ahead of the answer.
    calls_ahead: usize,
}

impl HeldHello {
    /// A relay listening in a directory of its own, not yet connected to.
    pub(super) fn listening() -> Self {
        let directory = atomos_testkit::shallow::directory("relay")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let socket = directory.path().join("relay");
        let listener =
            UnixListener::bind(&socket).unwrap_or_else(|error| panic!("{}", said(&error)));
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        Self {
            _directory: directory,
            socket,
            listener,
            state: Arc::default(),
            threads: Vec::new(),
            program: None,
        }
    }

    /// The bus address the program is given.
    pub(super) fn address(&self) -> String {
        format!("unix:path={}", self.socket.display())
    }

    /// Whether the program has connected, and, once it has, relays it to
    /// the test's bus.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(super) fn accepted(&mut self) -> bool {
        if self.program.is_some() {
            return true;
        }
        let program = match UnixListener::accept(&self.listener) {
            Ok((program, _)) => program,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(error) => panic!("{}", said(&error)),
        };
        program
            .set_nonblocking(false)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let address =
            gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        let path = address.strip_prefix("unix:path=").map_or_else(
            || panic!("the test's bus is not at a path: {address}"),
            |rest| rest.split(',').next().unwrap_or(rest),
        );
        let bus = UnixStream::connect(path).unwrap_or_else(|error| panic!("{}", said(&error)));
        let clone = |stream: &UnixStream| {
            stream
                .try_clone()
                .unwrap_or_else(|error| panic!("{}", said(&error)))
        };
        self.locked().program = Some(clone(&program));
        let begun = Arc::new(AtomicBool::new(false));
        self.threads.push(std::thread::spawn({
            let (from, to, begun) = (clone(&program), clone(&bus), begun.clone());
            move || upward(from, to, &begun)
        }));
        self.threads.push(std::thread::spawn({
            let (from, state) = (clone(&bus), self.state.clone());
            move || downward(from, &state, &begun)
        }));
        self.program = Some(program);
        true
    }

    /// The unique name the held answer gives the program, once the bus
    /// has answered its `Hello`.
    ///
    /// # Panics
    ///
    /// Where the bus's first message to the program was no method's
    /// answer: the relay then held nothing, and a test would prove nothing.
    pub(super) fn held_name(&self) -> Option<String> {
        let state = self.locked();
        if let Some(first) = state.first.filter(|first| *first != METHOD_RETURN) {
            panic!(
                "the bus's first message to the program is of type {first}, not its Hello's answer"
            );
        }
        state.name.clone()
    }

    /// Passes the held answer to the program, and from now on every
    /// message in its turn.
    pub(super) fn release(&self) {
        let mut state = self.locked();
        state.released = true;
        if let Some(held) = state.held.take() {
            deliver(&mut state, &held);
        }
    }

    /// The method calls that reached the program ahead of its `Hello`'s
    /// answer: each one GLib answered on a connection still starting.
    pub(super) fn calls_ahead(&self) -> usize {
        self.locked().calls_ahead
    }

    /// The relay's state, locked.
    fn locked(&self) -> MutexGuard<'_, Relayed> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for HeldHello {
    fn drop(&mut self) {
        if let Some(program) = self.program.take() {
            let _ = program.shutdown(std::net::Shutdown::Both);
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Passes the program's bytes to the bus, and says when the program has
/// begun its messages: `BEGIN` ends the authentication's lines.
fn upward(mut from: UnixStream, mut to: UnixStream, begun: &AtomicBool) {
    let mut lines = Vec::new();
    let mut buffer = [0_u8; 16384];
    while let Some(read) = read_some(&mut from, &mut buffer) {
        // Said before the bytes go on: the bus answers `BEGIN` only after.
        // Ordering: Acquire -- the flag is stored on this thread alone, so only its own
        // value is read; it publishes no other data.
        if !begun.load(Ordering::Acquire) {
            lines.extend_from_slice(&buffer[..read]);
            if lines.windows(7).any(|line| line == b"BEGIN\r\n") {
                // Ordering: Release -- pairs with the Acquire load in `downward`; only the
                // flag's own value passes, before the bytes that make the bus answer go on.
                begun.store(true, Ordering::Release);
            }
        }
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Both);
}

/// Passes the bus's bytes to the program: the authentication's lines as
/// they come, then message by message, the first -- the answer to
/// `Hello` -- held until it is released.
fn downward(mut from: UnixStream, state: &Mutex<Relayed>, begun: &AtomicBool) {
    let lock = || state.lock().unwrap_or_else(PoisonError::into_inner);
    let mut pending = Vec::new();
    let mut buffer = [0_u8; 16384];
    while let Some(read) = read_some(&mut from, &mut buffer) {
        // Ordering: Acquire -- pairs with the Release store in `upward`; only the flag's
        // own value is read, it publishes no other data.
        if !begun.load(Ordering::Acquire) {
            deliver(&mut lock(), &buffer[..read]);
            continue;
        }
        pending.extend_from_slice(&buffer[..read]);
        while let Some(length) = message_length(&pending).filter(|length| *length <= pending.len())
        {
            let message: Vec<u8> = pending.drain(..length).collect();
            let mut state = lock();
            let first = state.first.is_none();
            if first {
                state.first = Some(message[1]);
            }
            if first && message[1] == METHOD_RETURN {
                state.name = Some(unique_name(&message));
                state.held = Some(message);
            } else {
                if !state.released && message[1] == METHOD_CALL {
                    state.calls_ahead += 1;
                }
                deliver(&mut state, &message);
            }
        }
    }
    if let Some(program) = lock().program.take() {
        let _ = program.shutdown(std::net::Shutdown::Both);
    }
}

/// Reads what `from` has, into `buffer`: how much, or nothing at its end
/// or a failure. A read a signal interrupted is read again.
fn read_some(from: &mut UnixStream, buffer: &mut [u8]) -> Option<usize> {
    loop {
        match from.read(buffer) {
            Ok(0) => return None,
            Ok(read) => return Some(read),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// Writes `bytes` to the program; a program gone takes nothing.
fn deliver(state: &mut Relayed, bytes: &[u8]) {
    if let Some(program) = state.program.as_mut() {
        let _ = program.write_all(bytes);
    }
}

/// A number of a message's fixed header, in the message's byte order.
fn number(message: &[u8], at: usize) -> usize {
    let bytes = [
        message[at],
        message[at + 1],
        message[at + 2],
        message[at + 3],
    ];
    let value = if message[0] == b'l' {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    };
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Where a message's body starts: after the 16 bytes of its fixed header
/// and its header fields, padded to 8 (the D-Bus specification, "Message
/// Format").
fn body_start(message: &[u8]) -> usize {
    (16 + number(message, 12)).next_multiple_of(8)
}

/// The length of the message `pending` starts with, once its fixed header
/// is there.
fn message_length(pending: &[u8]) -> Option<usize> {
    (pending.len() >= 16).then(|| body_start(pending) + number(pending, 4))
}

/// The unique name the answer to `Hello` gives, its body's one string.
fn unique_name(answer: &[u8]) -> String {
    let start = body_start(answer);
    let length = number(answer, start);
    String::from_utf8_lossy(&answer[start + 4..start + 4 + length]).into_owned()
}
