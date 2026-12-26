// SPDX-License-Identifier: Apache-2.0

//! When a machine starts again into a version it wrote (M9.63;
//! fleet-management-complete §4.2.1; the owner's fleet question 5 of
//! 2026-12-18, which added two allowed waits to Q-480): one pure function,
//! [`decided`], from what the machine knows at a moment to what it does then.
//!
//! - **Without a desktop** the machine restarts in its maintenance windows
//!   ([`atomos_maintenance`]) -- at once where it writes `maintenance: any`
//!   -- and the deadline never overrides a window, but for a version that
//!   fixes a finding exploited in the wild: that one restarts at its
//!   deadline at the latest, and says so.
//! - **With a desktop and a person's session there**, the person is warned
//!   once, [`WARNING`] ahead, and the machine restarts then unless a block
//!   inhibitor of logind's on shutdown holds it -- the person's postponement
//!   (M17.40 offers it) -- until the deadline, never after it: at the
//!   deadline it restarts over every inhibitor. A person is never restarted
//!   sooner than [`WARNING`] after the warning, without exception: a version
//!   that comes late, at or past its deadline, restarts a quarter of an hour
//!   after it came, at the later of that and the deadline (the coordinator's
//!   ruling of 2026-12-24 on the review's third finding). The warning is
//!   said to the journal until M17.40 shows it to the person.
//! - **With a desktop and nobody there**, it restarts at once.
//! - **A machine that needs a PIN at every start** (Q-585) never restarts
//!   unattended: on a desktop only while a person's session is there, as
//!   above; otherwise -- and on a machine without a desktop, whoever is
//!   logged in to it remotely -- the version stays written and staged for
//!   the next start a person makes (M9.65 stages it).
//!
//! Before the deadline every restart honours logind's block inhibitors --
//! whoever holds one; from the deadline on none does. The restart is
//! systemd's, as the unit that waited for this moment succeeds: the
//! decision is all that honours an inhibitor, and nothing asks logind or
//! systemd's manager for anything. The decision is
//! taken again at each moment it names and at each change logind
//! announces ([`logind`]), so the function keeps no state but the moment
//! the warning was said, which the caller hands back.
//!
//! **A version written over one not yet run** (decision 0067, amended
//! 2026-12-26): the deadline belongs to the oldest version not yet run. A
//! later version takes it over and never moves it later
//! ([`crate::deadline::Deadline::kept_over`]), and the warning said for the
//! earlier version stands for the later one, which warns nobody anew
//! ([`logind::Kept`]): the restart moves later than that deadline only by
//! the warning's quarter of an hour, where the deadline falls inside it. A
//! stream of pushes so never puts the restart off -- it comes no later than
//! the first deadline and one warning. What is kept lasts as long as the
//! run of the program: a run that fails, and that systemd starts again,
//! starts from the version then written, and warns anew.

pub mod logind;

use atomos_maintenance::Maintenance;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

use crate::deadline::{Deadline, Urgency};

/// How long before a restart a person in front of the machine is warned:
/// fifteen minutes (fleet-management-complete §4.2.1).
pub const WARNING: SignedDuration = SignedDuration::from_mins(15);

/// How the machine restarts, as its build says ([`crate::settings`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Policy {
    /// It has no desktop: in its maintenance windows.
    Windows(Maintenance),
    /// It has a desktop: as the person's session there decides, within the
    /// deadline.
    Session,
}

impl Policy {
    /// The value of the settings' line `restart`: `session`, or the
    /// maintenance as written.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        match text {
            "session" => Some(Self::Session),
            _ => text.parse().ok().map(Self::Windows),
        }
    }
}

impl std::fmt::Display for Policy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Windows(maintenance) => write!(formatter, "{maintenance}"),
            Self::Session => formatter.write_str("session"),
        }
    }
}

/// How the machine opens its vault at a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlock {
    /// Unattended, by its TPM alone.
    Unattended,
    /// By a PIN a person types at every start (Q-585).
    Pin,
}

/// What the machine knows at a moment.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    /// The moment.
    pub now: Timestamp,
    /// The deadline of the version written, as its manifest signs it.
    pub deadline: Deadline,
    /// How it restarts.
    pub policy: &'a Policy,
    /// The zone its windows are in.
    pub zone: &'a TimeZone,
    /// How it opens its vault.
    pub unlock: Unlock,
    /// Whether a person's session is there.
    pub person: bool,
    /// Whether a block inhibitor on shutdown is held.
    pub inhibited: bool,
    /// When the person was warned of the restart, which comes no sooner
    /// than [`WARNING`] after it; none where nobody was yet.
    pub warned: Option<Timestamp>,
}

/// Whether a restart honours logind's block inhibitors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inhibitors {
    /// Before the deadline: a block inhibitor holds it.
    Honoured,
    /// At the deadline and after: none does -- the restart is systemd's
    /// own, as the unit that waited for it succeeds, which no inhibitor of
    /// logind's gates ([`logind`]).
    Overridden,
}

/// What the machine does at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// It restarts now.
    Restart(Inhibitors),
    /// It warns the person now of a restart at the moment named, and
    /// decides again then.
    Warn(Timestamp),
    /// It waits, and decides again at the moment named -- or, where none,
    /// at a change alone: a person's session, an inhibitor.
    Wait(Option<Timestamp>),
}

/// What the machine does at the moment `facts` describe.
#[must_use]
pub fn decided(facts: &Facts<'_>) -> Decision {
    let overdue = facts.now >= facts.deadline.at;
    match (facts.policy, facts.unlock, facts.person) {
        // Never unattended: a person's session at the desktop, or the next
        // start a person makes. A machine without a desktop has nobody at
        // its screen to type the PIN, whoever is logged in to it remotely.
        (_, Unlock::Pin, false) | (Policy::Windows(_), Unlock::Pin, true) => Decision::Wait(None),
        (Policy::Session, _, true) => in_front(facts),
        (Policy::Session, Unlock::Unattended, false) => unattended(facts, facts.now, overdue),
        (Policy::Windows(maintenance), Unlock::Unattended, _) => unattended(
            facts,
            due(maintenance, facts.zone, facts.deadline, facts.now),
            overdue,
        ),
    }
}

/// When a version written restarts the machine, as the machine knows it
/// without a person: what its report says ([`crate::report`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restarts {
    /// At the moment named: a machine without a desktop, in its window, or
    /// at the deadline of an exploited version where that comes first.
    At(Timestamp),
    /// As the person in session allows, within the deadline -- at once
    /// where nobody is.
    Session,
}

/// When the version whose deadline is `deadline` restarts the machine of
/// `policy`, its windows in `zone`, from `now` on, nothing held: the moment
/// [`decided`] restarts a machine without a desktop at, or a desktop's
/// person's.
#[must_use]
pub fn restarts(policy: &Policy, zone: &TimeZone, deadline: Deadline, now: Timestamp) -> Restarts {
    match policy {
        Policy::Windows(maintenance) => Restarts::At(due(maintenance, zone, deadline, now)),
        Policy::Session => Restarts::Session,
    }
}

/// The moment a machine without a desktop restarts, from `now` on: its
/// window's opening, or an exploited version's deadline where that comes
/// first -- `now` where it has come.
fn due(
    maintenance: &Maintenance,
    zone: &TimeZone,
    deadline: Deadline,
    now: Timestamp,
) -> Timestamp {
    let opening = maintenance.opening(now, zone);
    match deadline.urgency {
        Urgency::Exploited => opening.min(deadline.at.max(now)),
        Urgency::Ordinary => opening,
    }
}

/// A restart with nobody to warn, due at `due`.
fn unattended(facts: &Facts<'_>, due: Timestamp, overdue: bool) -> Decision {
    if facts.now < due {
        Decision::Wait(Some(due))
    } else if overdue {
        Decision::Restart(Inhibitors::Overridden)
    } else if facts.inhibited {
        Decision::Wait(Some(facts.deadline.at))
    } else {
        Decision::Restart(Inhibitors::Honoured)
    }
}

/// A restart with a person in front of the machine: warned once, and
/// restarted no sooner than [`WARNING`] after it -- past the deadline too,
/// where the version came late -- held by an inhibitor until the deadline.
/// While an inhibitor is held the warning waits until [`WARNING`] before
/// the deadline, so that the restart at the deadline is the one warned of:
/// it comes at the later of the deadline and a quarter of an hour after the
/// version came.
fn in_front(facts: &Facts<'_>) -> Decision {
    let deadline = facts.deadline.at;
    let last_warning = deadline.checked_sub(WARNING).unwrap_or(deadline);
    match facts.warned {
        None if facts.inhibited && facts.now < last_warning => Decision::Wait(Some(last_warning)),
        None => Decision::Warn(facts.now.checked_add(WARNING).unwrap_or(facts.now)),
        Some(warned) => {
            let due = warned.checked_add(WARNING).unwrap_or(warned);
            if facts.now < due {
                Decision::Wait(Some(due))
            } else if facts.now >= deadline {
                Decision::Restart(Inhibitors::Overridden)
            } else if facts.inhibited {
                Decision::Wait(Some(deadline))
            } else {
                Decision::Restart(Inhibitors::Honoured)
            }
        }
    }
}

/// Why what a restart is decided by does not read: the settings, the
/// version written or its manifest, the zone.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The update's settings.
    #[error("the update's settings do not read")]
    Settings(#[source] crate::machine::Error),
    /// No `restart` line in them.
    #[error("the update's settings say no `restart`")]
    NoPolicy,
    /// No `timezone` line in them.
    #[error("the update's settings say no `timezone`")]
    NoZone,
    /// A zone the system's tz database has not: the zone as the settings
    /// say it.
    #[error("the zone {0} is not in the tz database")]
    Zone(String),
    /// The version that runs.
    #[error("the version that runs does not read")]
    Running(#[source] crate::machine::Error),
    /// The ESP's versions.
    #[error("the versions on the ESP do not read")]
    Esp(#[source] crate::esp::Error),
    /// Nothing newer than what runs written.
    #[error("no version newer than {0} is on the ESP")]
    Unwritten(String),
    /// The written version's manifest file.
    #[error("{} does not read", at.display())]
    Read {
        /// The manifest's file.
        at: std::path::PathBuf,
        /// Why.
        #[source]
        cause: std::io::Error,
    },
    /// The written version's manifest.
    #[error("{} is no manifest", at.display())]
    Manifest {
        /// The manifest's file.
        at: std::path::PathBuf,
        /// Why.
        #[source]
        cause: crate::manifest::Error,
    },
    /// A proof's manifest where an update's is expected.
    #[error("{} is no update's manifest", .0.display())]
    Proof(std::path::PathBuf),
}

#[cfg(test)]
mod tests;
