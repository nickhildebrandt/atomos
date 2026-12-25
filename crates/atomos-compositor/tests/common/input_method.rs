// SPDX-License-Identifier: GPL-3.0-or-later

//! An input method of the tests' own: a client the session serves in the
//! input-method role, in a thread of the test, which does what an input
//! method such as fcitx5 does on `zwp_input_method_v2` -- it takes the
//! keyboard when a field is activated, hands the seat's keymap to a
//! virtual keyboard, types back every key it does not take, and turns one
//! key into text of its own -- and tells the test everything it was told,
//! waking the test's loop each time ([`started`]).

use std::cell::Cell;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use atomos_event_loop::Ping;
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall_process::Errno;
use atomos_wayland_protocols::input_method::client::zwp_input_method_keyboard_grab_v2::{
    self, ZwpInputMethodKeyboardGrabV2,
};
use atomos_wayland_protocols::input_method::client::zwp_input_method_manager_v2::ZwpInputMethodManagerV2;
use atomos_wayland_protocols::input_method::client::zwp_input_method_v2::{self, ZwpInputMethodV2};
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1;
use wayland_client::backend::WaylandError;
use wayland_client::protocol::wl_callback::{self, WlCallback};
use wayland_client::protocol::wl_keyboard::KeyState;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle, WEnum};

/// The key the tests' input method turns into text: J.
pub(crate) const J: u32 = 36;

/// The text it turns J into: Japanese, as an input method of CJK commits.
pub(crate) const JAPANESE: &str = "\u{65e5}\u{672c}\u{8a9e}";

/// What the input method does with its keyboard grab when no field takes
/// text: input methods differ, and a compositor must serve both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Deactivated {
    /// It keeps the grab.
    KeepsGrab,
    /// It lets the keyboard go, and takes it again at the next activation.
    LetsGrabGo,
}

/// What the input method was told, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Told {
    /// A field takes text.
    Activated,
    /// No field takes text.
    Deactivated,
    /// The field's surrounding text.
    Surrounding(String),
    /// The field's purpose, as the protocol numbers it.
    Purpose(u32),
    /// A key of its keyboard grab: its code, and whether it went down.
    Key(u32, bool),
    /// It was the second input method of the seat.
    Unavailable,
}

/// The stub input method's state in its thread.
struct Stub {
    told: Sender<Told>,
    /// Each round trip asked for, once its `done` came: how many asks it
    /// answers, counted from the first.
    synced: Sender<u64>,
    /// How many asks for a round trip it read so far: asks the eventfd
    /// added up before it was read are answered by one sync.
    asks_read: u64,
    /// The test's loop, woken after each event read.
    wake: Ping,
    /// What it does with its grab on a deactivation.
    deactivated: Deactivated,
    input_method: Option<ZwpInputMethodV2>,
    grab: Option<ZwpInputMethodKeyboardGrabV2>,
    keyboard: Option<ZwpVirtualKeyboardV1>,
    seat: Option<WlSeat>,
    manager: Option<ZwpInputMethodManagerV2>,
    keyboards: Option<ZwpVirtualKeyboardManagerV1>,
    dones: u32,
}

/// The input method running: what it was told arrives on [`Running::told`].
pub(crate) struct Running {
    pub(crate) told: Receiver<Told>,
    /// Each round trip asked for ([`Running::round_trip`]), once done: how
    /// many asks it answers, counted from the first.
    synced: Receiver<u64>,
    /// How many round trips were asked for so far.
    asked: Cell<u64>,
    /// Written to ask for a round trip: an eventfd the thread waits on
    /// beside its socket.
    asks: std::fs::File,
    thread: JoinHandle<()>,
}

impl Running {
    /// What it was told since the last call, taken.
    pub(crate) fn heard(&self) -> Vec<Told> {
        self.told.try_iter().collect()
    }

    /// The input method's round trip: it reads and answers everything the
    /// session sent it before this call, then asks `wl_display.sync`, whose
    /// `done` the session sends once it has read every request the method
    /// made before -- every answer to what came before is in. `turn` turns
    /// the session meanwhile, not past `until`, which it is handed; the
    /// method's thread wakes the turn as the `done` comes. Whether it came
    /// by `until`: a test that fails on it says so. The syncs are counted,
    /// so that a round trip waits for its own `done`, never for one of an
    /// earlier round trip that came late.
    #[must_use]
    pub(crate) fn round_trip(&self, until: Instant, mut turn: impl FnMut(Instant)) -> bool {
        let own = self.asked.get() + 1;
        self.asked.set(own);
        (&self.asks)
            .write_all(&1_u64.to_ne_bytes())
            .expect("the round trip asked for");
        loop {
            if self.synced.try_iter().any(|answered| answered >= own) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            turn(until);
        }
    }

    /// Whether its thread ended: the session hung up on it.
    pub(crate) fn has_ended(&self) -> bool {
        self.thread.is_finished()
    }
}

/// The input method, started on `stream`, the far end of a socket whose
/// near end the session serves in the input-method role; [`J`], pressed,
/// it turns into [`JAPANESE`], and on a deactivation it does with its
/// grab what `deactivated` says. It pings `wake` -- the test's loop --
/// after each event it read, so that a test waiting for what it was told
/// wakes as it is told.
pub(crate) fn started(stream: UnixStream, deactivated: Deactivated, wake: Ping) -> Running {
    let (told, heard) = channel();
    let (synced, round_tripped) = channel();
    let asked = std::fs::File::from(eventfd(0, EventfdFlags::CLOEXEC).expect("an eventfd"));
    let asks = asked.try_clone().expect("the eventfd");
    let thread = thread::spawn(move || {
        let Ok(connection) = Connection::from_socket(stream) else {
            return;
        };
        let mut queue = connection.new_event_queue();
        let handle = queue.handle();
        let _registry = connection.display().get_registry(&handle, ());
        let mut method = Stub {
            told,
            synced,
            asks_read: 0,
            wake,
            deactivated,
            input_method: None,
            grab: None,
            keyboard: None,
            seat: None,
            manager: None,
            keyboards: None,
            dones: 0,
        };
        // It runs until the session hangs up, as an input method does.
        while served(&connection, &mut queue, &mut method, &asked).is_ok() {}
    });
    Running {
        told: heard,
        synced: round_tripped,
        asked: Cell::new(0),
        asks,
        thread,
    }
}

/// Why the input method's thread ends: the session hung up, or its socket
/// failed.
#[derive(Debug)]
struct HungUp;

/// One turn of the input method's thread: what it read dispatched -- the
/// test's loop woken where that was anything -- and its requests sent;
/// then blocked until the session sends something, which is read, the
/// socket takes again what a full one held back, or the test asks for a
/// round trip ([`Running::round_trip`]), whose `wl_display.sync` is sent
/// once everything the session sent before the ask is read and answered.
fn served(
    connection: &Connection,
    queue: &mut EventQueue<Stub>,
    method: &mut Stub,
    mut asked: &std::fs::File,
) -> Result<(), HungUp> {
    dispatched(queue, method)?;
    let held_back = !sent(connection)?;
    let Some(guard) = queue.prepare_read() else {
        return Ok(());
    };
    let socket = guard.connection_fd();
    let mut polled = [
        PollFd::new(
            &socket,
            if held_back {
                PollFlags::IN | PollFlags::OUT
            } else {
                PollFlags::IN
            },
        ),
        PollFd::new(&asked, PollFlags::IN),
    ];
    match poll(&mut polled, None) {
        Ok(_) => {}
        // A signal ends the wait early: the next turn waits again.
        Err(Errno::INTR) => return Ok(()),
        Err(_) => return Err(HungUp),
    }
    let (readable, asking) = (
        !(polled[0].revents() - PollFlags::OUT).is_empty(),
        polled[1].revents().contains(PollFlags::IN),
    );
    if readable {
        read(guard)?;
    } else {
        drop(guard);
    }
    if asking {
        let mut count = [0; 8];
        asked.read_exact(&mut count).map_err(|_| HungUp)?;
        method.asks_read += u64::from_ne_bytes(count);
        // Everything the session sent before the ask is in the socket by
        // now: read whole and answered before the sync is asked.
        loop {
            dispatched(queue, method)?;
            let Some(guard) = queue.prepare_read() else {
                continue;
            };
            if read(guard)? == 0 {
                break;
            }
        }
        // Sent now, or with the next turn where the socket is full.
        let _sync = connection.display().sync(&queue.handle(), method.asks_read);
        let _sent = sent(connection)?;
    }
    Ok(())
}

/// The events read dispatched; the test's loop woken where they were any.
fn dispatched(queue: &mut EventQueue<Stub>, method: &mut Stub) -> Result<(), HungUp> {
    if queue.dispatch_pending(method).map_err(|_| HungUp)? > 0 {
        method.wake.ping();
    }
    Ok(())
}

/// What the socket holds, read without waiting: how many events it
/// queued, none where it held nothing.
fn read(guard: wayland_client::backend::ReadEventsGuard) -> Result<usize, HungUp> {
    match guard.read() {
        Ok(read) => Ok(read),
        Err(WaylandError::Io(error)) if error.kind() == ErrorKind::WouldBlock => Ok(0),
        Err(_) => Err(HungUp),
    }
}

/// The requests made so far sent to the session: whether all went, or a
/// full socket held some back for the next turn.
fn sent(connection: &Connection) -> Result<bool, HungUp> {
    match connection.flush() {
        Err(WaylandError::Io(error)) if error.kind() == ErrorKind::WouldBlock => Ok(false),
        Err(_) => Err(HungUp),
        Ok(()) => Ok(true),
    }
}

impl Stub {
    /// The input method made once its seat and manager are bound.
    fn begin(&mut self, handle: &QueueHandle<Self>) {
        if self.input_method.is_some() {
            return;
        }
        if let (Some(seat), Some(manager), Some(keyboards)) =
            (&self.seat, &self.manager, &self.keyboards)
        {
            self.input_method = Some(manager.get_input_method(seat, handle, ()));
            self.keyboard = Some(keyboards.create_virtual_keyboard(seat, handle, ()));
        }
    }
}

impl Dispatch<WlRegistry, ()> for Stub {
    fn event(
        state: &mut Self,
        registry: &WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _connection: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name, interface, ..
        } = event
        {
            match interface.as_str() {
                "wl_seat" => state.seat = Some(registry.bind(name, 1, handle, ())),
                "zwp_input_method_manager_v2" => {
                    state.manager = Some(registry.bind(name, 1, handle, ()));
                }
                "zwp_virtual_keyboard_manager_v1" => {
                    state.keyboards = Some(registry.bind(name, 1, handle, ()));
                }
                _ => {}
            }
            state.begin(handle);
        }
    }
}

impl Dispatch<ZwpInputMethodV2, ()> for Stub {
    fn event(
        state: &mut Self,
        method: &ZwpInputMethodV2,
        event: zwp_input_method_v2::Event,
        _data: &(),
        _connection: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        let told = match event {
            zwp_input_method_v2::Event::Activate => {
                // fcitx5 and IBus take the keyboard as a field is
                // activated.
                if state.grab.is_none() {
                    state.grab = Some(method.grab_keyboard(handle, ()));
                }
                Some(Told::Activated)
            }
            // A grab kept is passed over by the compositor all the same.
            zwp_input_method_v2::Event::Deactivate => {
                if state.deactivated == Deactivated::LetsGrabGo
                    && let Some(grab) = state.grab.take()
                {
                    grab.release();
                }
                Some(Told::Deactivated)
            }
            zwp_input_method_v2::Event::SurroundingText { text, .. } => {
                Some(Told::Surrounding(text))
            }
            zwp_input_method_v2::Event::ContentType { purpose, .. } => {
                Some(Told::Purpose(u32::from(purpose)))
            }
            zwp_input_method_v2::Event::Done => {
                state.dones += 1;
                None
            }
            zwp_input_method_v2::Event::Unavailable => Some(Told::Unavailable),
            // The cause of a change is the field's to know, not the tests'.
            zwp_input_method_v2::Event::TextChangeCause { .. } => None,
        };
        if let Some(told) = told {
            let _sent = state.told.send(told);
        }
    }
}

impl Dispatch<ZwpInputMethodKeyboardGrabV2, ()> for Stub {
    fn event(
        state: &mut Self,
        _grab: &ZwpInputMethodKeyboardGrabV2,
        event: zwp_input_method_keyboard_grab_v2::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        match event {
            // The seat's keymap handed on, as fcitx5 and IBus hand it.
            zwp_input_method_keyboard_grab_v2::Event::Keymap { format, fd, size } => {
                if let Some(keyboard) = &state.keyboard {
                    keyboard.keymap(u32::from(format), fd.as_fd(), size);
                }
            }
            zwp_input_method_keyboard_grab_v2::Event::Key {
                time,
                key,
                state: pressed,
                ..
            } => {
                let pressed = pressed == WEnum::Value(KeyState::Pressed);
                let _sent = state.told.send(Told::Key(key, pressed));
                if key == J {
                    if pressed && let Some(method) = &state.input_method {
                        method.commit_string(JAPANESE.to_owned());
                        method.commit(state.dones);
                    }
                } else if let Some(keyboard) = &state.keyboard {
                    keyboard.key(time, key, u32::from(pressed));
                }
            }
            zwp_input_method_keyboard_grab_v2::Event::Modifiers {
                mods_depressed,
                mods_latched,
                mods_locked,
                group,
                ..
            } => {
                if let Some(keyboard) = &state.keyboard {
                    keyboard.modifiers(mods_depressed, mods_latched, mods_locked, group);
                }
            }
            // It repeats no key itself.
            zwp_input_method_keyboard_grab_v2::Event::RepeatInfo { .. } => {}
        }
    }
}

impl Dispatch<WlCallback, u64> for Stub {
    fn event(
        state: &mut Self,
        _callback: &WlCallback,
        event: wl_callback::Event,
        asks: &u64,
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            let _sent = state.synced.send(*asks);
        }
    }
}

wayland_client::delegate_noop!(Stub: ignore WlSeat);
wayland_client::delegate_noop!(Stub: ZwpInputMethodManagerV2);
wayland_client::delegate_noop!(Stub: ZwpVirtualKeyboardManagerV1);
wayland_client::delegate_noop!(Stub: ZwpVirtualKeyboardV1);
