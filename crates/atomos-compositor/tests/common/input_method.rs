// SPDX-License-Identifier: GPL-3.0-or-later

//! An input method of the tests' own: a client the session serves in the
//! input-method role, in a thread of the test, which does what an input
//! method such as fcitx5 does on `zwp_input_method_v2` -- it takes the
//! keyboard when a field is activated, hands the seat's keymap to a
//! virtual keyboard, types back every key it does not take, and turns one
//! key into text of its own, and makes a popup for its candidates -- and
//! tells the test everything it was told.

use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};

use atomos_wayland_protocols::input_method::client::zwp_input_method_keyboard_grab_v2::{
    self, ZwpInputMethodKeyboardGrabV2,
};
use atomos_wayland_protocols::input_method::client::zwp_input_method_manager_v2::ZwpInputMethodManagerV2;
use atomos_wayland_protocols::input_method::client::zwp_input_method_v2::{self, ZwpInputMethodV2};
use atomos_wayland_protocols::input_method::client::zwp_input_popup_surface_v2::{
    self, ZwpInputPopupSurfaceV2,
};
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1;
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_keyboard::KeyState;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, QueueHandle, WEnum};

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
    /// The field's content type: its hint's bits and its purpose, as the
    /// protocol numbers them.
    ContentType {
        /// The hint's bits.
        hint: u32,
        /// The purpose.
        purpose: u32,
    },
    /// A key of its keyboard grab: its code, and whether it went down.
    Key(u32, bool),
    /// It was the second input method of the seat.
    Unavailable,
    /// Where its popup was told the field's text lies, in the popup's
    /// coordinates: x, y, width and height.
    Area(i32, i32, i32, i32),
}

/// The stub input method's state in its thread.
struct Stub {
    told: Sender<Told>,
    /// What it does with its grab on a deactivation.
    deactivated: Deactivated,
    input_method: Option<ZwpInputMethodV2>,
    grab: Option<ZwpInputMethodKeyboardGrabV2>,
    keyboard: Option<ZwpVirtualKeyboardV1>,
    seat: Option<WlSeat>,
    manager: Option<ZwpInputMethodManagerV2>,
    keyboards: Option<ZwpVirtualKeyboardManagerV1>,
    compositor: Option<WlCompositor>,
    /// Its popup, made once it and the compositor are bound, with its
    /// surface.
    popup: Option<(WlSurface, ZwpInputPopupSurfaceV2)>,
    dones: u32,
}

/// The input method running: what it was told arrives on [`Running::told`].
pub(crate) struct Running {
    pub(crate) told: Receiver<Told>,
    thread: JoinHandle<()>,
}

impl Running {
    /// What it was told since the last call, taken.
    pub(crate) fn heard(&self) -> Vec<Told> {
        self.told.try_iter().collect()
    }

    /// Whether its thread ended: the session hung up on it.
    pub(crate) fn has_ended(&self) -> bool {
        self.thread.is_finished()
    }
}

/// The input method, started on `stream`, the far end of a socket whose
/// near end the session serves in the input-method role; [`J`], pressed,
/// it turns into [`JAPANESE`], and on a deactivation it does with its
/// grab what `deactivated` says.
pub(crate) fn started(stream: UnixStream, deactivated: Deactivated) -> Running {
    let (told, heard) = channel();
    let thread = thread::spawn(move || {
        let Ok(connection) = Connection::from_socket(stream) else {
            return;
        };
        let mut queue = connection.new_event_queue();
        let handle = queue.handle();
        let _registry = connection.display().get_registry(&handle, ());
        let mut method = Stub {
            told,
            deactivated,
            input_method: None,
            grab: None,
            keyboard: None,
            seat: None,
            manager: None,
            keyboards: None,
            compositor: None,
            popup: None,
            dones: 0,
        };
        // It runs until the session hangs up, as an input method does.
        while queue.blocking_dispatch(&mut method).is_ok() {}
    });
    Running {
        told: heard,
        thread,
    }
}

impl Stub {
    /// The input method made once its seat and manager are bound, and its
    /// popup once the compositor is too.
    fn begin(&mut self, handle: &QueueHandle<Self>) {
        if self.input_method.is_none()
            && let (Some(seat), Some(manager), Some(keyboards)) =
                (&self.seat, &self.manager, &self.keyboards)
        {
            self.input_method = Some(manager.get_input_method(seat, handle, ()));
            self.keyboard = Some(keyboards.create_virtual_keyboard(seat, handle, ()));
        }
        if self.popup.is_none()
            && let (Some(method), Some(compositor)) = (&self.input_method, &self.compositor)
        {
            let surface = compositor.create_surface(handle, ());
            let popup = method.get_input_popup_surface(&surface, handle, ());
            self.popup = Some((surface, popup));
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
                "wl_compositor" => state.compositor = Some(registry.bind(name, 1, handle, ())),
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
                Some(Told::Surrounding(String::from(text)))
            }
            zwp_input_method_v2::Event::ContentType { hint, purpose } => Some(Told::ContentType {
                hint: u32::from(hint),
                purpose: u32::from(purpose),
            }),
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
                        method.commit_string(super::wire(JAPANESE));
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

impl Dispatch<ZwpInputPopupSurfaceV2, ()> for Stub {
    fn event(
        state: &mut Self,
        _popup: &ZwpInputPopupSurfaceV2,
        event: zwp_input_popup_surface_v2::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let zwp_input_popup_surface_v2::Event::TextInputRectangle {
            x,
            y,
            width,
            height,
        } = event;
        let _sent = state.told.send(Told::Area(x, y, width, height));
    }
}

wayland_client::delegate_noop!(Stub: ignore WlSeat);
wayland_client::delegate_noop!(Stub: ignore WlSurface);
wayland_client::delegate_noop!(Stub: WlCompositor);
wayland_client::delegate_noop!(Stub: ZwpInputMethodManagerV2);
wayland_client::delegate_noop!(Stub: ZwpVirtualKeyboardManagerV1);
wayland_client::delegate_noop!(Stub: ZwpVirtualKeyboardV1);
