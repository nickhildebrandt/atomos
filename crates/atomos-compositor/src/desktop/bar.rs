// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar's room: the work area is settled before an application's
//! window is shown, so that a window never moves under a click aimed at it
//! as the bar comes (the coordinator's ruling of 2026-12-24, finding 2 of
//! block shellinimage's review).
//!
//! The bar is a part of the shell, started by its own unit with the
//! session (decision D-20261222-2030), so it can come after an
//! application's window. A session that took its screen from the firmware
//! awaits its bar ([`Desktop::await_the_bar`]): an application's window
//! that shows meanwhile is held, unplaced and undrawn, and placed once the
//! bar is shown -- in the work area beneath it, where it then stays -- or
//! once [`BAR_AWAITED_US`] passed without one, as a session whose shell
//! cannot start still shows its windows. Once shown, the bar's room is
//! kept: a bar that ends and is started again by its unit leaves the work
//! area as it was, and a window shown while it is away is placed beneath
//! where it comes back.

use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_BAR_LATE;
use atomos_wayland_server::ObjectId;

use super::Desktop;
use super::handover::REVEAL_DEADLINE_US;

/// How long a session awaits its bar before it places the windows held
/// for it without one: the handover frame's wait for content
/// ([`REVEAL_DEADLINE_US`]), within which a shell that starts at all shows
/// its bar.
pub const BAR_AWAITED_US: i64 = REVEAL_DEADLINE_US;

/// The bar's room in the work area.
#[derive(Debug, Default)]
pub(super) struct Room {
    /// Until when the session awaits its bar, while it does.
    awaited_until: Option<i64>,
    /// The applications' windows shown while the bar is awaited, held
    /// unplaced, in the order they showed.
    held: Vec<ObjectId>,
    /// The height of the bar last shown: kept while it is away.
    kept: i32,
}

impl Desktop {
    /// From `now_us` on, the session awaits its bar for
    /// [`BAR_AWAITED_US`] at most: an application's window shown before it
    /// is held, and placed once the bar is shown or the wait ends.
    pub fn await_the_bar(&mut self, now_us: i64) {
        self.bar.awaited_until = Some(now_us.saturating_add(BAR_AWAITED_US));
    }

    /// When the wait for the bar ends, in microseconds, while the session
    /// awaits it.
    #[must_use]
    pub const fn bar_deadline(&self) -> Option<i64> {
        self.bar.awaited_until
    }

    /// Places the windows held for the bar where the wait for it ended at
    /// `now_us`, and says so: whether it did, and the screen is to be drawn
    /// anew.
    pub fn place_held_past_deadline(&mut self, now_us: i64) -> bool {
        if self.bar.awaited_until.is_none_or(|until| until > now_us) {
            return false;
        }
        self.said.push((
            Priority::Warning,
            &COMPOSITOR_BAR_LATE,
            format!(
                "no top bar was shown within {} ms: the windows are placed without its room",
                BAR_AWAITED_US / 1000
            ),
        ));
        self.place_held();
        true
    }

    /// Whether the window `id`, an application's that shows, is held for
    /// the bar: it is while the session awaits the bar.
    pub(super) fn held_for_the_bar(&mut self, id: &ObjectId) -> bool {
        if self.bar.awaited_until.is_none() {
            return false;
        }
        if !self.bar.held.contains(id) {
            self.bar.held.push(id.clone());
        }
        true
    }

    /// How many windows are held for the bar: at most those that show
    /// while the session awaits it.
    #[must_use]
    pub fn held_for_bar(&self) -> usize {
        self.bar.held.len()
    }

    /// The window `window` stopped being shown, or went: held for the bar
    /// no more, so that windows made and closed while the bar is awaited
    /// leave nothing behind them.
    pub(super) fn bar_forgets(&mut self, window: &ObjectId) {
        self.bar.held.retain(|id| id != window);
    }

    /// The bar is shown, at `height`: its room is kept from now on, and
    /// the windows held for it are placed beneath it.
    pub(super) fn bar_shown(&mut self, height: i32) {
        self.bar.kept = height;
        if self.bar.awaited_until.is_some() {
            self.place_held();
        }
    }

    /// The height of the bar last shown, kept while it is away.
    pub(super) const fn kept_bar(&self) -> i32 {
        self.bar.kept
    }

    /// Ends the wait for the bar and places each window held for it that
    /// still shows, in the order they showed.
    fn place_held(&mut self) {
        self.bar.awaited_until = None;
        for id in std::mem::take(&mut self.bar.held) {
            if let Some(index) = self.index_of(&id)
                && self.windows[index].location.is_none()
                && self.windows[index].toplevel.is_mapped()
            {
                self.window_mapped(index, &id);
            }
        }
        self.attach_dialogs();
    }
}
