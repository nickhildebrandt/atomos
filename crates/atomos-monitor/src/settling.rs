// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Arrivals and departures settled before anything moves (decision 0341).
//!
//! Mutter, `KWin` and kanshi configure every set the kernel reports, as soon
//! as it reports it: a dock whose monitors come up one after another, an
//! MST hub that brings its second monitor up a second after its first, a
//! monitor whose link bounces, each passes through sets nobody has, and
//! each such set is configured -- a mode set, windows moved, the scales and
//! the primary of a set nobody wanted (Mutter's issues 549 and 2742, KDE's
//! 478994 and 479694). Here nothing is applied until the monitors have
//! settled:
//!
//! - **Quiet first.** A set is applied once the device has said nothing new
//!   for [`QUIET_KNOWN`] where the set is one the machine knows -- the dock
//!   at the desk, the laptop alone -- and for [`QUIET_UNKNOWN`] where it is
//!   not, which is where a hub that is still bringing its monitors up looks
//!   like a new set. However long the words keep coming, a set is applied
//!   [`LONGEST`] after the first.
//! - **Back where it was is no change.** A set that returns to the one
//!   applied before it settled -- a link that bounced, a monitor that
//!   blinked -- moves nothing at all.
//! - **Nothing on the screen, the short wait.** Where no monitor the
//!   applied configuration shows is left, the screen is dark, and the set
//!   waits [`QUIET_KNOWN`] whether the machine knows it or not: the
//!   commonest docked desk -- the lid closed, one monitor -- goes dark
//!   whenever that monitor's link bounces or it drops off the link in deep
//!   sleep, and half a second of a screen already black spares every
//!   window a move to the panel behind the lid and back.
//! - **Asleep, nothing moves.** While the screens are asleep -- blanked for
//!   want of the person, or the machine suspended -- a monitor that sleeps
//!   deeply drops off the link (`DisplayPort`'s deep sleep; Mutter's issue
//!   1703, KDE's 528196), and what is reported is recorded but not applied.
//!   When they wake, the quiet starts anew from the waking: the monitors
//!   that come back with the screens are there before anything is decided.
//!   `KWin` holds a monitor gone while the screens are off for two seconds;
//!   here it is held for as long as they are off.

use crate::set::{Key, Set};

/// How long the device must say nothing new before a set the machine knows
/// is applied, in microseconds.
pub const QUIET_KNOWN: i64 = 500_000;

/// How long the device must say nothing new before a set the machine does
/// not know is applied, in microseconds: long enough for a hub that brings
/// its monitors up one by one.
pub const QUIET_UNKNOWN: i64 = 2_000_000;

/// The longest a set waits after the first word of a change, in
/// microseconds, however long the words keep coming.
pub const LONGEST: i64 = 6_000_000;

/// A change reported and not yet applied.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    /// The set reported last.
    set: Set,
    /// Whether the machine knows it.
    known: bool,
    /// When the change began, or the screens last woke.
    since: i64,
    /// When the device last said something.
    last: i64,
}

/// The monitors' settling: the set applied, the monitors it shows, whether
/// the screens are awake, and the change waiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settling {
    applied: Set,
    shown: Vec<Key>,
    awake: bool,
    pending: Option<Pending>,
}

impl Settling {
    /// The settling of a session that applied `set`, showing the monitors
    /// of `shown`, its screens awake.
    #[must_use]
    pub const fn new(set: Set, shown: Vec<Key>) -> Self {
        Self {
            applied: set,
            shown,
            awake: true,
            pending: None,
        }
    }

    /// The device reported `set` at `now`, a set the machine knows where
    /// `known` -- as [`crate::layout::Layouts::knows`] answers.
    pub fn observe(&mut self, now: i64, set: Set, known: bool) {
        if set == self.applied {
            self.pending = None;
            return;
        }
        let since = self.pending.as_ref().map_or(now, |pending| pending.since);
        self.pending = Some(Pending {
            set,
            known,
            since,
            last: now,
        });
    }

    /// The screens went to sleep, or woke, at `now`: on waking the quiet
    /// and the longest wait start anew.
    pub fn set_awake(&mut self, now: i64, awake: bool) {
        if awake
            && !self.awake
            && let Some(pending) = &mut self.pending
        {
            pending.since = now;
            pending.last = now;
        }
        self.awake = awake;
    }

    /// Whether no monitor the applied configuration shows is in `set`: it
    /// then waits the short quiet, known or not. A
    /// monitor is the same by its EDID wherever it is plugged, so a twin
    /// whose key gains or loses its connector as its twin comes and goes
    /// is still there; where a twin left, the one still there may be the
    /// one shown, and the set waits its quiet.
    fn dark(&self, set: &Set) -> bool {
        !self.shown.iter().any(|shown| {
            let monitor = shown.monitor();
            set.keys().iter().any(|key| key.monitor() == monitor)
        })
    }

    /// When the change waiting is due, where one is and the screens are
    /// awake: the time to look again.
    #[must_use]
    pub fn due_at(&self) -> Option<i64> {
        let pending = self.pending.as_ref().filter(|_| self.awake)?;
        let quiet = if pending.known || self.dark(&pending.set) {
            QUIET_KNOWN
        } else {
            QUIET_UNKNOWN
        };
        Some(
            pending
                .last
                .saturating_add(quiet)
                .min(pending.since.saturating_add(LONGEST)),
        )
    }

    /// The set to apply at `now`, where the change waiting has settled; it
    /// is no longer waiting, and the caller says what it then shows by
    /// [`Settling::applied`].
    pub fn due(&mut self, now: i64) -> Option<Set> {
        if self.due_at()? > now {
            return None;
        }
        self.pending.take().map(|pending| pending.set)
    }

    /// The configuration of `set` applied, showing the monitors of
    /// `shown`.
    pub fn applied(&mut self, set: Set, shown: Vec<Key>) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.set == set)
        {
            self.pending = None;
        }
        self.applied = set;
        self.shown = shown;
    }
}
