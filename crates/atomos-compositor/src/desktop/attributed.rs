// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop's part of the attribution of frames ([`crate::attribution`]):
//! each commit counted by its surface, named by its client and its role,
//! and each frame of a head attributed, while the attribution is switched
//! on; off, nothing is counted.

use atomos_wayland::access;
use atomos_wayland::compositor::{self, Role, role};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::Resource as _;

use super::Desktop;
use crate::attribution::{Attribution, Outcome, Summary, Surface};

/// What a client named by the role of the shell's it was granted is said
/// with before the role's word, so that no application's id an app chose
/// can read as a part of the shell's: `shell:panel`, never `panel`.
const SHELL_ROLE_PREFIX: &str = "shell:";

impl Desktop {
    /// Switches the attribution of frames on -- counting from its next
    /// frame or commit, or on where it is on already -- or off; what was
    /// counted when it is switched off is returned, to be said, its
    /// interval ending at the clients' last dispatch.
    pub fn set_attributing(&mut self, on: bool) -> Option<Summary> {
        if on {
            self.attribution.get_or_insert_with(Attribution::new);
            None
        } else {
            self.attribution.take()?.take(self.dispatched_us)
        }
    }

    /// Whether the attribution of frames is on.
    #[must_use]
    pub const fn is_attributing(&self) -> bool {
        self.attribution.is_some()
    }

    /// `surface` committed: what it shows changed where `changed`, and it
    /// asked for a frame callback where `asked`.
    pub(super) fn attribute_commit(&mut self, surface: &WlSurface, changed: bool, asked: bool) {
        let Some(mut attribution) = self.attribution.take() else {
            return;
        };
        attribution.committed(
            &surface.id(),
            || self.attributed(surface),
            changed,
            asked,
            self.dispatched_us,
        );
        self.attribution = Some(attribution);
    }

    /// A frame of the head at index `head` -- 0 the primary one --
    /// dispatched at `now_us`, which came to `outcome`: attributed, each
    /// surface counted for it seen as the primary output's last frame
    /// found it (`Desktop::is_exposed`).
    pub fn attribute_frame(&mut self, head: usize, outcome: Outcome, now_us: i64) {
        let animating = self.is_animating();
        let Some(mut attribution) = self.attribution.take() else {
            return;
        };
        attribution.frame(
            head,
            outcome,
            animating,
            |surface| self.is_exposed(surface),
            now_us,
        );
        self.attribution = Some(attribution);
    }

    /// The session's heads laid out anew, `count` of them
    /// ([`Attribution::laid_out`]).
    pub fn attribution_laid_out(&mut self, count: usize) {
        if let Some(attribution) = self.attribution.as_mut() {
            attribution.laid_out(count);
        }
    }

    /// `surface` destroyed: nothing of it waits for a frame
    /// ([`Attribution::forget`]).
    pub(super) fn attribution_forgets(&mut self, surface: &WlSurface) {
        if let Some(attribution) = self.attribution.as_mut() {
            attribution.forget(&surface.id());
        }
    }

    /// How many surfaces the attribution holds waiting for a frame
    /// ([`Attribution::waiting`]); none where it is off.
    #[must_use]
    pub fn attribution_waiting(&self) -> usize {
        self.attribution.as_ref().map_or(0, Attribution::waiting)
    }

    /// When the attribution's interval is to be said, where one runs.
    #[must_use]
    pub fn attribution_deadline(&self) -> Option<i64> {
        self.attribution.as_ref().and_then(Attribution::deadline)
    }

    /// The attribution's interval, where it is due at `now_us`, taken.
    pub fn take_attributed(&mut self, now_us: i64) -> Option<Summary> {
        self.attribution.as_mut()?.take_due(now_us)
    }

    /// `surface` as the attribution names it: its client by the role of
    /// the shell's it was granted, after [`SHELL_ROLE_PREFIX`], or the
    /// application's id of its own window -- the window its tree's root is
    /// -- or else of another window of its client; the surface by its role
    /// and its protocol object. Never a title.
    fn attributed(&self, surface: &WlSurface) -> Surface {
        let client = surface.client();
        let granted = client
            .as_ref()
            .and_then(access::role_of)
            .map(|role| format!("{SHELL_ROLE_PREFIX}{}", role.word()));
        let id = client.as_ref().map(wayland_server::Client::id);
        let mut root = surface.clone();
        while let Some(parent) = compositor::parent(&root) {
            root = parent;
        }
        let named = granted
            .or_else(|| {
                let index = self.window_of(&root)?;
                self.windows[index].toplevel.app_id().map(String::from)
            })
            .or_else(|| {
                let window = self.window_of_client(id.as_ref()?)?;
                window.toplevel.app_id().map(String::from)
            })
            .unwrap_or_else(|| String::from("unnamed"));
        Surface {
            client: named,
            surface: format!(
                "{} wl_surface@{}",
                role_word(role(surface)),
                surface.id().protocol_id()
            ),
        }
    }
}

/// A surface's role as the attribution says it: the protocol's name of
/// the interface that gave it.
const fn role_word(role: Option<Role>) -> &'static str {
    match role {
        Some(Role::Subsurface) => "wl_subsurface",
        Some(Role::XdgToplevel) => "xdg_toplevel",
        Some(Role::XdgPopup) => "xdg_popup",
        Some(Role::Cursor) => "wl_pointer_cursor",
        Some(Role::InputPopup) => "zwp_input_popup_surface_v2",
        Some(Role::LockSurface) => "ext_session_lock_surface_v1",
        Some(Role::DragIcon) => "wl_data_device_icon",
        Some(Role::Caption) => "atomos_shell_v1_caption",
        None => "no_role",
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland::compositor::Role;

    use super::role_word;

    /// Verifies: M22.426. Technique: partition, one role each. Oracle: the
    /// protocols' names of the interfaces that give each role.
    #[test]
    fn a_role_is_said_by_the_interface_that_gave_it() {
        let said = [
            Some(Role::Subsurface),
            Some(Role::XdgToplevel),
            Some(Role::XdgPopup),
            Some(Role::Cursor),
            Some(Role::InputPopup),
            Some(Role::LockSurface),
            Some(Role::DragIcon),
            Some(Role::Caption),
            None,
        ]
        .map(role_word);
        assert_eq!(
            said,
            [
                "wl_subsurface",
                "xdg_toplevel",
                "xdg_popup",
                "wl_pointer_cursor",
                "zwp_input_popup_surface_v2",
                "ext_session_lock_surface_v1",
                "wl_data_device_icon",
                "atomos_shell_v1_caption",
                "no_role",
            ]
        );
    }
}
