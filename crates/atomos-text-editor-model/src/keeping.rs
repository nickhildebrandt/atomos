// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! When a document's text is kept (new in the port): the timer of its
//! draft and the timer of its save by itself, both waiting the
//! preferences' `auto-save-delay`.
//!
//! - **The draft** (the desktop's rulebook, R22.13): its timer is armed at
//!   the first edit no draft holds yet, and later edits move it not; so a
//!   draft follows every edit within the delay, also while the person types
//!   without a pause, which a wait counted from the last edit would put off
//!   until they stop (the coordinator's ruling on speed-r11 Q1 (a),
//!   2026-12-30).
//! - **The save by itself** (roadmap M12.22): its timer is armed again at
//!   every edit, so that the file is written the delay after the last
//!   edit, once typing stops, and not over and over while it goes on.
//!
//! A timer is armed for its wait to the millisecond, the unit of GLib's
//! precise timers (`g_timeout_add`), rounded up so that it never runs
//! before its moment. A timer counted in whole seconds
//! (`g_timeout_add_seconds`) is the wrong one here: GLib moves its moment
//! to a whole second of its own, so that it runs with every other such
//! timer -- up to three quarters of a second later, or a quarter earlier
//! (`g_timeout_set_expiration`, gmain.c) --, and a draft due 2 s after an
//! edit could come 2.75 s after it.
//!
//! The module reads no clock: the program arms its timer at the edit
//! itself, and a test drives the edits and the timers' runs on a clock of
//! its own.

use std::time::Duration;

/// One timer that keeps a document's text -- its draft's, or its save by
/// itself's -- `T` being the program's handle of it, by which it is
/// removed (GLib's `SourceId`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keeping<T> {
    /// The timer armed, where one is.
    timer: Option<T>,
}

impl<T> Default for Keeping<T> {
    fn default() -> Self {
        Self { timer: None }
    }
}

impl<T> Keeping<T> {
    /// The text was edited, and its draft is written `delay` after the
    /// first edit no draft holds: where no timer is armed, `arm` is handed
    /// the wait (to the millisecond, rounded up) and returns the timer it
    /// armed; where one is, this edit is held by the draft it writes, and
    /// nothing moves.
    pub fn arm_from_first_edit(&mut self, delay: Duration, arm: impl FnOnce(Duration) -> T) {
        if self.timer.is_none() {
            self.timer = Some(arm(to_the_millisecond(delay)));
        }
    }

    /// The text was edited, and the document saves itself `delay` after
    /// its last edit: `arm` is handed the wait (to the millisecond, rounded
    /// up) and returns the timer it armed, which replaces the one armed
    /// before; that one, where there was one, is returned for the program to
    /// remove.
    #[must_use = "the timer replaced is to be removed, or the file is saved twice"]
    pub fn arm_from_last_edit(
        &mut self,
        delay: Duration,
        arm: impl FnOnce(Duration) -> T,
    ) -> Option<T> {
        self.timer.replace(arm(to_the_millisecond(delay)))
    }

    /// The timer ran, or is to be removed: it is taken, and the next edit
    /// arms a timer anew.
    pub const fn take(&mut self) -> Option<T> {
        self.timer.take()
    }
}

/// `wait`, rounded up to a whole millisecond: GLib's precise timer takes
/// whole milliseconds, and a wait rounded down would run before its moment.
fn to_the_millisecond(wait: Duration) -> Duration {
    let below = wait.subsec_nanos() % NANOSECONDS_PER_MILLISECOND;
    if below == 0 {
        wait
    } else {
        wait.saturating_add(Duration::from_nanos(u64::from(
            NANOSECONDS_PER_MILLISECOND - below,
        )))
    }
}

/// The nanoseconds of a millisecond.
const NANOSECONDS_PER_MILLISECOND: u32 = 1_000_000;
