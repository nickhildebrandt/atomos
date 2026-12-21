// SPDX-License-Identifier: GPL-3.0-or-later

//! Which window has the focus, and the order windows are stacked and were
//! used in: Mutter's `meta_window_activate`, `meta_window_raise`, its MRU
//! list and `focus_ancestor_or_mru_window`.
//!
//! A window that maps is focused and raised (Mutter's `focus-new-windows`,
//! `smart`, gives a Wayland window the focus, since none says when it was
//! asked for). A window focused is told it is activated, and the one before
//! it that it no longer is; a window of another client than the one whose
//! popup holds a grab ends the grab. A window that goes hands the focus to its
//! parent where that is shown, and to the window used most recently before
//! it otherwise. The keyboard follows: to the topmost popup holding a grab,
//! or the active window, or nowhere while the compositor holds it or the
//! session is away from the front of its seat.

use atomos_wayland::seat::Modifiers;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use wayland_server::Resource;
use wayland_server::backend::ObjectId;

use super::{Desktop, Press};

impl Desktop {
    /// The window with the focus, by its surface.
    #[must_use]
    pub const fn active(&self) -> Option<&ObjectId> {
        self.active.as_ref()
    }

    /// The windows shown, most recently focused first, each with its
    /// application id: what the switcher switches between.
    #[must_use]
    pub fn recent_windows(&self) -> Vec<(ObjectId, Option<String>)> {
        self.recent
            .iter()
            .filter_map(|id| {
                let window = &self.windows[self.index_of(id)?];
                window.location?;
                Some((id.clone(), window.toplevel.app_id()))
            })
            .collect()
    }

    /// Focuses the window of the surface `window` and raises it, as
    /// Mutter's `meta_window_activate` does; a window not shown is left.
    pub fn activate(&mut self, window: &ObjectId) {
        let Some(index) = self.index_of(window) else {
            return;
        };
        if self.windows[index].location.is_none() {
            return;
        }
        // Another client's window focused ends a grab, as Mutter's focus
        // moving away from the grabbing client does.
        let client = self.windows[index]
            .toplevel
            .wl_surface()
            .client()
            .map(|client| client.id());
        if self
            .grab_client()
            .is_some_and(|holder| Some(&holder) != client.as_ref())
        {
            self.dismiss_popups();
        }
        // The focus gone to another client, the last press is no longer
        // one a client with the focus was told of.
        if self
            .pressed
            .as_ref()
            .is_some_and(|press| Some(&press.client) != client.as_ref())
        {
            self.pressed = None;
        }
        self.raise(index);
        self.recent.retain(|id| id != window);
        self.recent.insert(0, window.clone());
        if self.active.as_ref() != Some(window) {
            if let Some(old) = self.active.replace(window.clone()) {
                self.tell_activated(&old, false);
            }
            self.tell_activated(window, true);
        }
        self.focus_keyboard();
    }

    /// Whether the compositor holds the keyboard: while it does, the client
    /// that had the focus is told it left, and its last press grants no
    /// grab or move any more; let go, the focus comes back.
    pub fn hold_keyboard(&mut self, holding: bool) {
        self.holding = holding;
        if holding {
            self.pressed = None;
        }
        self.focus_keyboard();
    }

    /// The session left the front of its seat (`in_front` false) at `time`,
    /// or came back to it. Away, the clients with the keyboard and the
    /// pointer are told they left, and the buttons held, the implicit grab
    /// and a move end, as Mutter's seat lets go of a device it no longer
    /// reads; the last press grants nothing any more. Back, the keyboard
    /// and the pointer go where they belong.
    pub fn set_in_front(&mut self, in_front: bool, time: u32) {
        self.away = !in_front;
        if !in_front {
            self.pressed = None;
            self.let_go_of_buttons();
        }
        self.focus_keyboard();
        self.repick(time);
    }

    /// Shows the window of the surface `window` above every other while
    /// the switcher chooses it; `None` puts it back.
    pub fn set_preview(&mut self, window: Option<ObjectId>) {
        if self.preview != window {
            self.preview = window;
            self.damaged = true;
            self.pointer.stale = true;
        }
    }

    /// The key `code` pressed or released at `time`, told to the client
    /// with the keyboard's focus.
    pub fn key(&mut self, time: u32, code: u32, pressed: bool) {
        if let Some(serial) = self.seat.key(time, code, pressed)
            && pressed
            && let Some(client) = self
                .seat
                .keyboard_focus()
                .and_then(|surface| surface.client())
        {
            self.pressed = Some(Press {
                serial,
                client: client.id(),
                button: false,
            });
        }
    }

    /// The modifiers as they are now, told to the client with the focus
    /// where they changed.
    pub fn set_modifiers(&self, modifiers: Modifiers) {
        self.seat.set_modifiers(modifiers);
    }

    /// Forgets the keys held, whose releases will not come: the session's
    /// keyboards were taken away.
    pub fn forget_keys(&self) {
        self.seat.forget_keys();
    }

    /// The window of the surface `window` stopped being shown, or went: it
    /// leaves the list of the recent, and where it had the focus, the
    /// focus goes to `parent`, where that is a window shown, or the window
    /// used before it.
    pub(super) fn window_gone(&mut self, window: &ObjectId, parent: Option<&WlSurface>) {
        self.dismiss_orphans();
        self.recent.retain(|id| id != window);
        if self.preview.as_ref() == Some(window) {
            self.preview = None;
        }
        self.pointer.stale = true;
        if self.active.as_ref() != Some(window) {
            return;
        }
        // Unmapped, it is told it is no longer activated by the configure
        // of its next initial commit.
        self.tell_activated(window, false);
        self.active = None;
        let shown = |id: &ObjectId| {
            self.index_of(id)
                .is_some_and(|index| self.windows[index].location.is_some())
        };
        let next = parent
            .map(Resource::id)
            .filter(|id| shown(id))
            .or_else(|| self.recent.iter().find(|id| shown(id)).cloned());
        match next {
            Some(next) => self.activate(&next),
            None => self.focus_keyboard(),
        }
    }

    /// Moves the keyboard's focus to where it belongs now: nowhere while
    /// the compositor holds it, else the topmost popup holding a grab,
    /// else the active window.
    pub(super) fn focus_keyboard(&mut self) {
        let target = if self.holding || self.away {
            None
        } else {
            self.popups
                .iter()
                .rev()
                .find(|popup| popup.grab.is_some() && popup.location.is_some())
                .map(|popup| popup.popup.wl_surface().clone())
                .or_else(|| {
                    let index = self.index_of(self.active.as_ref()?)?;
                    Some(self.windows[index].toplevel.wl_surface().clone())
                })
        };
        self.seat.set_keyboard_focus(target.as_ref());
    }

    /// The index in the stack of the window of the surface `window`.
    pub(super) fn index_of(&self, window: &ObjectId) -> Option<usize> {
        self.windows
            .iter()
            .position(|held| held.toplevel.wl_surface().id() == *window)
    }

    /// Puts the window at `index` above every other.
    fn raise(&mut self, index: usize) {
        if index + 1 < self.windows.len() {
            let window = self.windows.remove(index);
            self.windows.push(window);
            self.damaged = true;
            self.pointer.stale = true;
        }
    }

    /// Tells the window of the surface `window` whether it is activated:
    /// asked only where that changed. A window not yet configured is told
    /// by its first configure.
    fn tell_activated(&self, window: &ObjectId, activated: bool) {
        let Some(index) = self.index_of(window) else {
            return;
        };
        let toplevel = &self.windows[index].toplevel;
        toplevel.with_pending(|pending| {
            pending
                .states
                .retain(|state| *state != xdg_toplevel::State::Activated);
            if activated {
                pending.states.push(xdg_toplevel::State::Activated);
            }
        });
        if toplevel.is_configure_sent() {
            let _serial = toplevel.send_configure();
        }
    }
}
