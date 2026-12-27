// SPDX-License-Identifier: GPL-3.0-or-later

//! Text input and the input method (decision 0222): which field takes text
//! from the input method, what the input method is told of it, where keys
//! go while it does, and what it types back.
//!
//! GNOME has gnome-shell drive its input method over D-Bus, and Mutter offer
//! `zwp_text_input_v3` to its clients; here the input method is a client of
//! its own, the one the compositor served in the input method's role
//! (`atomos_wayland_protocols::role::ShellRole::InputMethod`), speaking
//! `zwp_input_method_v2`, so that
//! the compositor holds no input method's code and no bus. What reaches it
//! follows Mutter's `MetaWaylandTextInput` and wlroots' input-method relay:
//!
//! - **The field that takes text** is the enabled text input of the
//!   surface with the keyboard's focus
//!   ([`atomos_wayland::text_input::TextInputState::active`]). The
//!   input method is activated for it and told what it says of itself at
//!   each commit, deactivated when it is disabled, destroyed or loses the
//!   focus, and reactivated for another.
//! - **A sensitive field is withheld** (desktop-quality SE-31): a password
//!   or a PIN, hidden text, sensitive data, or a purpose the protocol's
//!   version does not name
//!   ([`atomos_wayland::text_input::TextState::is_sensitive`]). The input
//!   method is deactivated, told nothing of it, and its keyboard grab passed
//!   over: every key goes straight to the field's client, as on a plain
//!   keyboard. fcitx5 switches to a plain keyboard for a password field of
//!   its own accord; here the compositor decides, so no input method can do
//!   otherwise.
//! - **Keys go to the input method** only while it is active and holds the
//!   keyboard; the compositor's own bindings come first, as they do before
//!   any client. A key's release goes where its press went -- to the
//!   field's client where the input method let the keyboard go before it
//!   came, and the client holds the key it typed back; a client never hears
//!   a key go up that the seat does not hold for it. The input method types
//!   the keys it does not take back through its virtual keyboard, which
//!   reach the client with the focus as typed keys do, and says the
//!   modifiers the client is to see; when it lets go, the client is told
//!   the modifiers held again. When the session's keyboards are taken away,
//!   it is told every key it took went up.
//! - **The input method's popups are told where the field's cursor is**
//!   ([`atomos_wayland::input_method::in_popup`]): the rectangle the
//!   field's client said in its surface's coordinates, unchanged, in the
//!   coordinates of a popup at the origin it is to be placed at -- below
//!   the cursor until roadmap M22.89 places and draws popups, which none
//!   is yet -- at each activation and each change, at text-input version 2
//!   when the field's surface commits, so that it changes in the frame the
//!   text does; never of a sensitive field, which the input method is not
//!   activated for.
//! - **Text-input version 2 stays in the compositor** where the input
//!   method's protocol cannot carry it (decision 0222, amended): the
//!   actions a field offers are checked and not kept, the input panel's show
//!   and hide passed over, as there is no panel, and no language, preedit
//!   hint or action is sent, as `zwp_input_method_v2` delivers none
//!   ([`atomos_wayland::text_input`] says each).

use atomos_journal::Priority;
use atomos_wayland::input_method::InputMethodHandler;
use atomos_wayland::seat::Modifiers;
use atomos_wayland::text_input::{Sent, TextInputData, TextInputHandler};
use atomos_wayland::virtual_keyboard::VirtualKeyboardHandler;
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ZwpTextInputV3;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::Resource;

use super::Desktop;
use crate::time::callback_time;

impl Desktop {
    /// The text inputs' focus moved with the keyboard's: the input method
    /// follows.
    pub(super) fn text_focus_moved(&mut self) {
        self.text_input
            .set_focus(self.seat.keyboard_focus().as_ref());
        self.relay_field();
    }

    /// Tells the input method of the field that takes text now, or that
    /// none does: activated for a new one, told what the one it serves said
    /// of itself, deactivated where none takes text or the one that does is
    /// sensitive.
    fn relay_field(&mut self) {
        let field = self.text_input.active().and_then(|input| {
            let text = input.data::<TextInputData>()?.current();
            (!text.is_sensitive()).then_some((input, text))
        });
        match field {
            Some((input, text)) if self.serving.as_ref() == Some(&input) => {
                self.input_method.update(&text);
            }
            Some((input, text)) => {
                self.input_method.deactivate();
                self.input_method.activate(&text);
                self.serving = Some(input);
                self.tell_modifiers();
            }
            None => {
                let served = self.serving.take().is_some();
                self.input_method.deactivate();
                if served {
                    self.tell_modifiers();
                }
            }
        }
    }

    /// The focused `surface` committed: a cursor rectangle a field of
    /// text-input version 2 held aside applies now, and the input method's
    /// popups are told where the field it serves moved.
    pub(super) fn text_surface_committed(&mut self, surface: &WlSurface) {
        if !self.text_input.surface_committed(surface) {
            return;
        }
        if let Some(text) = self
            .serving
            .as_ref()
            .and_then(|input| input.data::<TextInputData>())
            .map(TextInputData::current)
        {
            self.input_method.cursor_moved(&text);
        }
    }

    /// Whether keys go to the input method now: it is active for a field
    /// and holds the keyboard.
    fn keys_to_input_method(&self) -> bool {
        self.serving.is_some() && self.input_method.is_active() && self.input_method.is_grabbing()
    }

    /// Hands the key `code`, pressed or released at `time`, to the input
    /// method where it takes keys now -- or where it took the key's press;
    /// whether it was handed there. A release whose press the input method
    /// took goes to it while it holds the keyboard; once it let go, the
    /// release is the client's where the key is held there -- typed back
    /// through the virtual keyboard, whose own release will not come now.
    pub(super) fn key_to_input_method(&mut self, time: u32, code: u32, pressed: bool) -> bool {
        if pressed {
            if !self.keys_to_input_method() {
                return false;
            }
            // It holds the keyboard, so the key is its.
            let _told = self.input_method.key(time, code, true);
            self.input_method_keys.push(code);
            return true;
        }
        if !self.input_method_keys.contains(&code) {
            return false;
        }
        self.input_method_keys.retain(|held| *held != code);
        if self.input_method.key(time, code, false).is_none() {
            self.release_to_client(time, code);
        }
        true
    }

    /// Releases the key `code` at `time` for the client with the focus,
    /// where the seat holds it: a client never hears a key go up that it
    /// did not hear go down.
    fn release_to_client(&mut self, time: u32, code: u32) {
        if self.seat.is_held(code) {
            self.key_to_client(time, code, false);
        }
    }

    /// Tells the input method that every key it took went up: the
    /// session's keyboards were taken away, and the releases will not
    /// come. It repeats a key it holds itself, and would repeat it on.
    pub(super) fn input_method_keys_lost(&mut self) {
        let time = callback_time(self.dispatched_us);
        for code in std::mem::take(&mut self.input_method_keys) {
            let _told = self.input_method.key(time, code, false);
        }
    }

    /// The modifiers as the keyboard holds them, told where keys go now:
    /// to the input method, or to the client with the focus.
    fn tell_modifiers(&self) {
        if self.keys_to_input_method() {
            self.input_method.modifiers(self.modifiers);
        } else {
            self.seat.set_modifiers(self.modifiers);
        }
    }

    /// Takes the modifiers the keyboard holds now: told to whom keys go.
    pub(super) fn modifiers_changed(&mut self, modifiers: Modifiers) {
        self.modifiers = modifiers;
        self.tell_modifiers();
    }
}

impl TextInputHandler for Desktop {
    fn text_input_committed(&mut self, _text_input: &ZwpTextInputV3) {
        self.relay_field();
    }

    fn text_input_destroyed(&mut self, _text_input: &ZwpTextInputV3) {
        // The field served, where it was this one, is no longer active: the
        // relay deactivates the input method and tells the modifiers.
        self.relay_field();
    }
}

impl InputMethodHandler for Desktop {
    fn input_method_committed(&mut self, sent: Sent) {
        // An input method's commit applies while it is active, which it is
        // for the field served alone.
        self.text_input.send(self.serving.as_ref(), &sent);
    }

    fn input_method_arrived(&mut self) {
        // The field that takes text, where one does, is the new input
        // method's to be activated for.
        self.serving = None;
        self.relay_field();
    }

    fn keyboard_grabbed(&mut self) {
        self.tell_modifiers();
    }

    fn input_method_left(&mut self) {
        self.tell_modifiers();
    }
}

/// The virtual keyboard types into the field the input method serves, and
/// nowhere else (decision 0222, "The threat model"): a press or modifiers
/// it sends reach the client with the focus only while keys go to the input
/// method -- it is active for a field that is not sensitive, and holds the
/// keyboard -- which is when it types back what it does not take. Never
/// into a password field, never into a client with no field enabled, never
/// while it let the keyboard go. A release goes through always, where the
/// client holds the key: it never heard a key go down that does not come
/// up.
impl VirtualKeyboardHandler for Desktop {
    fn virtual_key(&mut self, time: u32, key: u32, pressed: bool) {
        if !pressed {
            self.release_to_client(time, key);
        } else if self.keys_to_input_method() {
            self.key_to_client(time, key, true);
        }
    }

    fn virtual_modifiers(&mut self, modifiers: Modifiers) {
        if self.keys_to_input_method() {
            self.seat.set_modifiers(modifiers);
        }
    }

    fn keymap_refused(&mut self) {
        self.said.push((
            Priority::Warning,
            "a virtual keyboard named a keymap that is not the seat's, and types nothing"
                .to_owned(),
        ));
    }

    fn virtual_keyboard_destroyed(&mut self, held: Vec<u32>) {
        let time = callback_time(self.dispatched_us);
        for key in held {
            self.release_to_client(time, key);
        }
    }
}
