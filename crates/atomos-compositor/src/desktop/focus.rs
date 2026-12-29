// SPDX-License-Identifier: GPL-3.0-or-later

//! Which window has the focus, and the order windows are stacked and were
//! used in: Mutter's `meta_window_activate`, `meta_window_raise`, its MRU
//! list and `focus_ancestor_or_mru_window`.
//!
//! A window that maps is focused and raised (Mutter's `focus-new-windows`,
//! `smart`, gives a Wayland window the focus, since none says when it was
//! asked for). A window focused is told it is activated, and the one before
//! it that it no longer is; a window of another client than the one whose
//! popup holds a grab ends the grab. A window focused on another workspace
//! shows that workspace, and a minimised one is shown again. A window that
//! goes, is minimised or is moved to another workspace hands the focus to
//! its parent where that is shown, and to the window used most recently
//! before it on the workspace shown otherwise; a workspace shown focuses the
//! window used most recently on it. The shell's own windows are never
//! focused this way and are in no list of the recent. The keyboard follows:
//! to the topmost popup holding a grab, or, while the overview shows, to
//! the overview's component, or the active window, or nowhere while the
//! compositor holds it or the session is away from the front of its seat.

use atomos_wayland::seat::{Modifiers, ResolvedKey};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource;

use super::ready::Typed;
use super::responsiveness::Awaited;
use super::{Changed, Desktop, Press, Suspension, Window, WindowNumber};
use crate::input::keyboard::Resolution;
use crate::input::milliseconds;

/// What is kept of a window no longer shown, to say it went: its surface,
/// its number, and whether the shell was told of it.
#[derive(Debug)]
pub(super) struct Gone {
    window: ObjectId,
    number: WindowNumber,
    told: bool,
    /// Whether it was a question of the protected dialog, shown.
    prompt: bool,
}

impl Gone {
    /// `window` going: the shell is told it closed, and again of it if it
    /// is shown again, under the same number; it no longer takes a place
    /// it was given; and it starts anew as to its suspension and its next
    /// first configure without the state. A window withheld stays so: its
    /// first buffer shows it, as it shows any window withheld and not
    /// suspended ([`Desktop::committed_drawn`]).
    pub(super) fn of(window: &mut Window) -> Self {
        let gone = Self {
            window: window.toplevel.wl_surface().id(),
            number: window.number,
            told: window.told.take().is_some(),
            prompt: window.part == Some(super::ShellSurface::Prompt) && window.location.is_some(),
        };
        window.pending = None;
        window.location = None;
        window.suspension = Suspension::Active;
        window.toplevel.with_pending(|pending| {
            pending
                .states
                .retain(|state| *state != xdg_toplevel::State::Suspended);
        });
        gone
    }
}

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
                Some((id.clone(), window.toplevel.app_id().map(String::from)))
            })
            .collect()
    }

    /// Focuses the window of the surface `window` and raises it, as
    /// Mutter's `meta_window_activate` does; a window not shown is left.
    pub fn activate(&mut self, window: &ObjectId) {
        let Some(index) = self.index_of(window) else {
            return;
        };
        if self.windows[index].location.is_none() || self.windows[index].part.is_some() {
            return;
        }
        if self.windows[index].minimised {
            self.windows[index].minimised = false;
            self.changed = Changed::Places;
            self.pointer.stale = true;
        }
        let workspace = self.windows[index].workspace;
        if workspace != self.management.workspaces.active() {
            self.management.workspaces.show(workspace);
            self.changed = Changed::Places;
            self.pointer.stale = true;
            // Settling renumbers workspaces, never moves a window in the
            // stack: `index` is still the window's.
            self.settle_workspaces();
            self.lay_out_overview();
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
        self.tell_focus();
    }

    /// No window has the focus any more: the one that had it is told it is
    /// no longer activated.
    pub(super) fn unfocus(&mut self) {
        if let Some(old) = self.active.take() {
            self.tell_activated(&old, false);
        }
        self.focus_keyboard();
        self.tell_focus();
    }

    /// The window of `window`, which had the focus, no longer shows on the
    /// workspace shown: the window used most recently before it there has
    /// the focus, or none.
    pub(super) fn focus_next_on_workspace(&mut self, window: &ObjectId) {
        let active = self.management.workspaces.active();
        let next = self
            .recent
            .iter()
            .filter(|id| *id != window)
            .find(|id| {
                self.index_of(id)
                    .is_some_and(|index| self.windows[index].is_shown_on(active))
            })
            .cloned();
        match next {
            Some(next) => self.activate(&next),
            None => self.unfocus(),
        }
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
    /// reads; the last press grants nothing any more; a switch fading out
    /// is over, with no frame to come. Back, the keyboard and the pointer
    /// go where they belong.
    pub fn set_in_front(&mut self, in_front: bool, time: u32) {
        self.away = !in_front;
        if !in_front {
            self.pressed = None;
            self.let_go_of_buttons();
            self.finish_switcher_fade();
        }
        self.focus_keyboard();
        self.repick(time);
    }

    /// The key `code` pressed or released at `time_us`, meaning
    /// `resolution`, told to the input method uncomposed where it takes
    /// keys, else composed by the seat's composer to the client with the
    /// keyboard's focus. Counted where it was handed to either
    /// ([`Desktop::keys_handed`]): a key of the seat's keyboards, never one
    /// a virtual keyboard types, and one held for the overview's component
    /// only once it is handed on.
    pub fn key(&mut self, time_us: i64, code: u32, pressed: bool, resolution: &Resolution) {
        // A key typed while an opening of the overview awaits its
        // component is held with what it means (`ready`): copied only
        // once a hold is under way, and wiped where it is held, as every
        // copy of a key's meaning is wiped as it ends (`Resolution`).
        if self.holds_typed()
            && self.hold_typed(Typed::Key {
                time_us,
                code,
                pressed,
                resolution: resolution.clone(),
            })
        {
            return;
        }
        let handed = self.key_to_input_method(time_us, code, pressed, resolution)
            || self.type_to_client(milliseconds(time_us), code, pressed, resolution);
        self.count_handed(handed);
    }

    /// Counts a key of the seat's keyboards as handed on, where `handed`
    /// ([`Desktop::keys_handed`]).
    pub(super) fn count_handed(&mut self, handed: bool) {
        if handed {
            self.keys_handed = self.keys_handed.saturating_add(1);
        }
    }

    /// The key `code` pressed or released at `time`, meaning `resolved`,
    /// told to the client with the keyboard's focus; whether one was told.
    pub(super) fn key_to_client(
        &mut self,
        time: u32,
        code: u32,
        pressed: bool,
        resolved: &ResolvedKey,
    ) -> bool {
        let client = self
            .seat
            .keyboard_focus()
            .and_then(|surface| surface.client())
            .map(|client| client.id());
        let Some((serial, client)) = self.seat.key(time, code, pressed, resolved).zip(client)
        else {
            return false;
        };
        if pressed {
            self.want_answer(client.clone(), Awaited::Press);
            self.pressed = Some(Press {
                serial,
                released: None,
                client,
                button: false,
            });
        } else if let Some(press) = self.pressed.as_mut().filter(|press| press.client == client) {
            press.released = Some(serial);
        }
        true
    }

    /// The presses and releases of the seat's keyboards' keys handed to
    /// the client with the keyboard's focus or to the input method that
    /// holds the keyboard, since the desktop began: what a test counts of
    /// the keys it typed (`session::keys_counted`, roadmap M0.622). A key a
    /// virtual keyboard types is not counted: no keyboard of the seat's
    /// typed it.
    #[must_use]
    pub const fn keys_handed(&self) -> u64 {
        self.keys_handed
    }

    /// The modifiers as they are now, told to the input method where it
    /// takes keys, else to the client with the focus, where they changed.
    pub fn set_modifiers(&mut self, modifiers: Modifiers) {
        if self.hold_typed(Typed::Modifiers(modifiers)) {
            return;
        }
        self.modifiers_changed(modifiers);
    }

    /// Forgets the keys held, whose releases will not come: the session's
    /// keyboards were taken away. The input method is told the keys it took
    /// went up.
    pub fn forget_keys(&mut self) {
        self.seat.forget_keys();
        self.text_composer.forget_keys();
        self.input_method_keys_lost();
    }

    /// The window of the surface `window` stopped being shown, or went: it
    /// leaves the list of the recent, and where it had the focus, the
    /// focus goes to `parent`, where that is a window shown, or the window
    /// used before it.
    pub(super) fn window_gone(&mut self, gone: &Gone, parent: Option<&WlSurface>) {
        let window = &gone.window;
        self.prompt_window_gone(gone.prompt);
        self.dismiss_orphans();
        self.recent.retain(|id| id != window);
        self.pointer.stale = true;
        self.end_grabs_of(window);
        if gone.told {
            self.record(super::ShellChange::WindowClosed(gone.number));
        }
        self.follow_work_area();
        self.settle_workspaces();
        self.lay_out_overview();
        // The switcher goes on without it.
        self.keep_switchable();
        if self.active.as_ref() != Some(window) {
            self.focus_keyboard();
            return;
        }
        // Unmapped, it is told it is no longer activated by the configure
        // of its next initial commit; gone, it is told nothing.
        self.tell_activated(window, false);
        self.active = None;
        let workspace = self.management.workspaces.active();
        let shown = |id: &ObjectId| {
            self.index_of(id)
                .is_some_and(|index| self.windows[index].is_shown_on(workspace))
        };
        let next = parent
            .map(Resource::id)
            .filter(|id| shown(id))
            .or_else(|| self.recent.iter().find(|id| shown(id)).cloned());
        if let Some(next) = next {
            self.activate(&next);
        } else {
            self.focus_keyboard();
            self.tell_focus();
        }
    }

    /// Moves the keyboard's focus to where it belongs now: nowhere while
    /// the session is away; else, while a question of the protected dialog
    /// is shown, the question shown last once a frame showing it was
    /// presented, and nowhere before -- given afresh, so that no key held
    /// before reaches it ([`prompt`](super::prompt)); else nowhere while the
    /// compositor holds it, else the lock screen while the session is
    /// locked, else the topmost popup holding a grab, else the overview's
    /// component while the overview shows, else the active window, or the
    /// close dialog over it (`liveness`). What was typed for the overview's
    /// component while an opening awaited it follows, by the one rule
    /// asked here ([`ready`](super::ready)): handed on to the component as
    /// it takes the keyboard, dropped where the keyboard is another's, and
    /// the keyboard given afresh while the wait lasts.
    pub(super) fn focus_keyboard(&mut self) {
        let prompting = !self.away && self.is_prompting();
        let (target, overview) = if prompting {
            (self.prompt_keyboard(), false)
        } else if self.holding || self.away {
            (None, false)
        } else if self.lock.is_engaged() {
            (self.lock_keyboard(), false)
        } else if let Some(popup) = self
            .popups
            .iter()
            .rev()
            .find(|popup| popup.grab.is_some() && popup.location.is_some())
        {
            (Some(popup.popup.wl_surface().clone()), false)
        } else if self.management.overview.shown {
            (self.overview_surface(), true)
        } else {
            let target = self.active.as_ref().and_then(|active| {
                let index = self.index_of(active)?;
                // The close dialog over the window takes the keys the
                // window would have had (`liveness`).
                Some(
                    self.close_dialog_surface()
                        .unwrap_or_else(|| self.windows[index].toplevel.wl_surface().clone()),
                )
            });
            (target, false)
        };
        let (afresh, handed) = self.typed_follows_the_keyboard(overview, target.as_ref());
        self.give_keyboard_from_prompt(target.as_ref(), prompting, afresh);
        self.text_focus_moved();
        if let Some(held) = handed {
            self.hand_on_typed(&held);
        }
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
            self.changed = Changed::Places;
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
