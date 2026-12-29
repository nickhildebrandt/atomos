// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/wayland/meta-wayland-activation.c`; read in behaviour, written anew on
//! `atomos-wayland`.
//!
//! Activation (`xdg_activation_v1`): which client may hand another window
//! the focus, as Mutter's `meta-wayland-activation.c` decides it.
//!
//! A token is granted for an input event the person made: the serial of the
//! last press of a key or a button a client was told of, or any serial
//! since up to the last key's release (`Press::named_by`, decision 0116;
//! Mutter's `meta_wayland_keyboard_can_grab_surface` takes the press's or
//! the release's alone), asked by that client while it still has the focus
//! of the device that serial came from -- so a program in the background
//! cannot take the focus from the person's work. A component of the shell is granted one whenever it asks: the dock and
//! the search launch apps for the person, and pass the token on as
//! `XDG_ACTIVATION_TOKEN`. The protected dialog is no such component: it
//! launches nothing, so it is granted one as any client is, for the
//! person's press, and holds no privilege of activation (roadmap M22.227).
//! Nor is the clipboard history, a program that draws nothing and launches
//! nothing (roadmap M22.161).
//! A token handed back, not used before and not older than its lifetime,
//! raises and focuses the window of the surface it names, where that
//! window is shown and the person pressed nothing -- no key, no button, no
//! gesture begun, whatever it reached -- since
//! the token was made: a token held back while the person turned to other
//! work takes nothing from it. Where a press came since, or the session is
//! locked, the window is marked as wanting the person's attention instead,
//! and the person's act raises it. A window not yet shown keeps the
//! token, judged so as it shows ([`Desktop::focus_shown`]): a token is one
//! of the grounds of the focus (the rulebook's R22.88), and showing is
//! none.

use atomos_wayland::access::Access;
use atomos_wayland::activation::{ActivationHandler, ActivationState, TokenData};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::Resource;

use super::focus::Granted;
use super::{Desktop, Ground};

/// Whether a client of `access` activates as it likes: a component of the
/// shell, but the protected dialog and the clipboard history, which launch
/// nothing. Such a client is granted a token whenever it asks, and its own
/// window is focused as it shows.
pub(super) const fn activates(access: &Access) -> bool {
    matches!(
        access,
        Access::Shell(role) if !matches!(role, ShellRole::Prompt | ShellRole::ClipboardHistory)
    )
}

impl ActivationHandler for Desktop {
    fn activation_state(&mut self) -> &mut ActivationState {
        &mut self.activation
    }

    fn monotonic_us(&self) -> i64 {
        self.dispatched_us
    }

    fn inputs(&self) -> u64 {
        self.inputs
    }

    fn token_requested(&mut self, data: &TokenData) -> bool {
        if activates(&data.access) {
            return true;
        }
        let Some((serial, _seat)) = &data.serial else {
            return false;
        };
        self.pressed.as_ref().is_some_and(|press| {
            press.named_by(*serial).is_some_and(|pointer| {
                data.client.as_ref() == Some(&press.client)
                    && self.has_focus(&press.client, pointer)
            })
        })
    }

    fn activation_requested(&mut self, data: TokenData, surface: WlSurface) {
        let Some(index) = self.window_of(&surface) else {
            return;
        };
        let granted = Granted {
            made_us: data.created_us,
            inputs: data.inputs,
        };
        if self.windows[index].location.is_none() {
            // Not yet shown: judged as it shows.
            self.windows[index].granted = Some(granted);
        } else if !self.lock.is_engaged() && self.holds(granted) {
            self.focus(&surface.id(), Ground::Token);
        } else {
            // Nothing is raised over the lock screen, nor by a token the
            // person's next press came after.
            self.want_attention(&surface.id());
        }
    }
}
