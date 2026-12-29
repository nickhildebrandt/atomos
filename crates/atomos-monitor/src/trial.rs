// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/meta-monitor-manager.c`; read in behaviour and not translated,
//! a change by hand checked whole before it is tried.
//!
//! A change made by hand, taken back unless it is confirmed (decision
//! 0341).
//!
//! A configuration asked for on the Displays page is applied at once and
//! kept only once the person confirms it: a mode the monitor shows as black,
//! or a scale that leaves the confirmation out of reach, ends by itself
//! after [`CONFIRMATION`], 20 seconds, as Mutter's
//! `DEFAULT_DISPLAY_CONFIGURATION_TIMEOUT` and gnome-shell's dialog do
//! (`KScreen` takes 15). A [`Trial`] holds what was shown before it; how it
//! ends says what follows ([`Trial::end`]):
//!
//! - **confirmed**: the new configuration is kept, and what was asked for
//!   is handed back to be remembered for its set, as the person's own and
//!   as the machine's last used ([`crate::layout::Layouts::remember`]): a
//!   layout the person met as the machine's becomes theirs so;
//! - **refused by the kernel**: the previous one is applied again at once,
//!   and that is said -- the last configuration that worked;
//! - **not confirmed in time**: the previous one is applied again;
//! - **the set changed** -- a monitor unplugged before the person
//!   answered: nothing of the trial is remembered, and the new set's own
//!   configuration is applied, as any arrival's is.
//!
//! What was asked for is the trial's own until it is confirmed: no other
//! ending hands it back, so nothing of a change taken back can be
//! remembered.

use crate::layout::Layout;
use crate::set::Set;

/// How long a change by hand waits for its confirmation, in microseconds.
pub const CONFIRMATION: i64 = 20_000_000;

/// How a trial ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The person confirmed it.
    Confirmed,
    /// The kernel refused the configuration.
    Refused,
    /// No confirmation came within [`CONFIRMATION`].
    Expired,
    /// The set changed before an answer came.
    Departed,
}

/// What follows the end of a trial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Then<C> {
    /// The configuration shown is kept: what was asked for, to be
    /// remembered for the set.
    Keep {
        /// The set it was asked for.
        set: Set,
        /// What was asked for.
        asked: Layout,
    },
    /// The configuration shown before is applied again; nothing is
    /// remembered.
    Restore(C),
    /// Nothing is remembered, and the new set's own configuration is
    /// applied.
    Abandon,
}

/// A change by hand waiting for its confirmation: its set, what was asked
/// for, what was shown before it, and when it ends by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trial<C> {
    set: Set,
    asked: Layout,
    previous: C,
    deadline: i64,
}

impl<C> Trial<C> {
    /// A trial of `asked`, a change to `set`, begun at `now`, `previous`
    /// what was shown before it.
    #[must_use]
    pub const fn begin(set: Set, asked: Layout, previous: C, now: i64) -> Self {
        Self {
            set,
            asked,
            previous,
            deadline: now.saturating_add(CONFIRMATION),
        }
    }

    /// What was asked for.
    #[must_use]
    pub const fn asked(&self) -> &Layout {
        &self.asked
    }

    /// What was shown before it.
    #[must_use]
    pub const fn previous(&self) -> &C {
        &self.previous
    }

    /// The set it changes.
    #[must_use]
    pub const fn set(&self) -> &Set {
        &self.set
    }

    /// When it ends by itself.
    #[must_use]
    pub const fn deadline(&self) -> i64 {
        self.deadline
    }

    /// Whether it has ended by itself at `now`.
    #[must_use]
    pub const fn expired(&self, now: i64) -> bool {
        now >= self.deadline
    }

    /// What follows its `ending`.
    #[must_use]
    pub fn end(self, ending: Ending) -> Then<C> {
        match ending {
            Ending::Confirmed => Then::Keep {
                set: self.set,
                asked: self.asked,
            },
            Ending::Refused | Ending::Expired => Then::Restore(self.previous),
            Ending::Departed => Then::Abandon,
        }
    }
}
