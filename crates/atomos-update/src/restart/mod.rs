// SPDX-License-Identifier: Apache-2.0

//! When a machine starts again into a version it wrote (M9.63;
//! fleet-management-complete §4.2.1; D-20261229-2152-4, the owner's answer
//! to uo-1): one pure function, [`decided`], from what the machine knows at
//! a moment to what it does then.
//!
//! - **With a desktop and a person in front of it** -- a session of the
//!   class `user` at a seat, not a remote one ([`logind`]) -- the person is
//!   warned once, [`WARNING`] ahead, and the machine restarts then unless a
//!   block inhibitor of logind's on shutdown holds it: the person's
//!   postponement (M17.40 offers it). A person is never restarted sooner
//!   than [`WARNING`] after the warning, without exception. The warning is
//!   said to the journal until M17.40 shows it to the person.
//! - **Nobody in front of it**, or a machine without a desktop, restarts at
//!   once.
//!
//! Every restart honours logind's block inhibitors -- whoever holds one --
//! until the version's deadline, and from the deadline on none does. Only
//! a version marked security-critical has a deadline
//! ([`crate::deadline`]); one that has none is held by an inhibitor for as
//! long as it is held. While nothing computes the class (05-updateclass)
//! no version has a deadline, and no restart is enforced.
//!
//! The restart is systemd's, as the unit that waited for this moment
//! succeeds and starts the one that starts the machine again (on a server
//! of a site's cluster once the cluster's admission let it, which is asked
//! only now): the decision is all that honours an inhibitor, and nothing
//! asks logind or systemd's manager for anything. The decision is taken
//! again at each moment it names and at each change logind announces
//! ([`logind`]), so the function keeps no state but the moment the warning
//! was said, which the caller hands back.
//!
//! **A version written over one not yet run** (decision 0067, amended
//! 2026-12-29): the deadline belongs to the oldest version not yet run. A
//! later version takes it over and never moves it later
//! ([`crate::deadline::kept_over`]), and the warning said for the earlier
//! version stands for the later one, which warns nobody anew
//! ([`logind::Kept`]): the restart moves later than that deadline only by
//! the warning's quarter of an hour, where the deadline falls inside it. A
//! stream of pushes so never puts the restart off -- it comes no later than
//! the first deadline and one warning. What is kept lasts as long as the
//! run of the program: a run that fails, and that systemd starts again,
//! starts from the version then written, and warns anew.

pub mod logind;

use jiff::{SignedDuration, Timestamp};

use crate::deadline::Deadline;

/// How long before a restart a person in front of the machine is warned:
/// fifteen minutes (fleet-management-complete §4.2.1).
pub const WARNING: SignedDuration = SignedDuration::from_mins(15);

/// How the machine restarts, as its build says ([`crate::settings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// It has a desktop: as the person in front of it allows, at once
    /// where nobody is.
    Session,
    /// It has none: at once, nobody to warn.
    Unattended,
}

impl Policy {
    /// The value of the settings' line `restart`: `session` or
    /// `unattended`.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        match text {
            "session" => Some(Self::Session),
            "unattended" => Some(Self::Unattended),
            _ => None,
        }
    }
}

impl std::fmt::Display for Policy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Session => "session",
            Self::Unattended => "unattended",
        })
    }
}

/// What the machine knows at a moment.
#[derive(Debug, Clone, Copy)]
pub struct Facts {
    /// The moment.
    pub now: Timestamp,
    /// The deadline of the version written, as its manifest signs it: none
    /// for a version not marked security-critical.
    pub deadline: Option<Deadline>,
    /// How it restarts.
    pub policy: Policy,
    /// Whether a person is in front of it.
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
    /// Before the deadline, or where there is none: a block inhibitor
    /// holds it.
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
    /// at a change alone: a person in front of it, an inhibitor.
    Wait(Option<Timestamp>),
}

/// What the machine does at the moment `facts` describe.
#[must_use]
pub fn decided(facts: &Facts) -> Decision {
    match (facts.policy, facts.person) {
        (Policy::Session, true) => in_front(facts),
        (Policy::Session, false) | (Policy::Unattended, _) => unattended(facts),
    }
}

/// Whether the deadline, where there is one, has come.
fn overdue(facts: &Facts) -> bool {
    facts
        .deadline
        .is_some_and(|deadline| facts.now >= deadline.at)
}

/// A restart with nobody to warn: at once, held by an inhibitor until the
/// deadline -- for as long as it is held, where there is none.
fn unattended(facts: &Facts) -> Decision {
    if overdue(facts) {
        Decision::Restart(Inhibitors::Overridden)
    } else if facts.inhibited {
        Decision::Wait(facts.deadline.map(|deadline| deadline.at))
    } else {
        Decision::Restart(Inhibitors::Honoured)
    }
}

/// A restart with a person in front of the machine: warned once, and
/// restarted no sooner than [`WARNING`] after it -- past the deadline too,
/// where the version came late -- held by an inhibitor until the deadline.
/// While an inhibitor is held the warning waits -- until [`WARNING`] before
/// the deadline, or the inhibitor's release where there is none -- so that
/// the restart warned of is the one that comes: at the later of the
/// deadline and a quarter of an hour after the version came.
fn in_front(facts: &Facts) -> Decision {
    let last_warning = facts
        .deadline
        .map(|deadline| deadline.at.checked_sub(WARNING).unwrap_or(deadline.at));
    match facts.warned {
        None if facts.inhibited && last_warning.is_none_or(|last| facts.now < last) => {
            Decision::Wait(last_warning)
        }
        None => Decision::Warn(facts.now.checked_add(WARNING).unwrap_or(facts.now)),
        Some(warned) => {
            let due = warned.checked_add(WARNING).unwrap_or(warned);
            if facts.now < due {
                Decision::Wait(Some(due))
            } else if overdue(facts) {
                Decision::Restart(Inhibitors::Overridden)
            } else if facts.inhibited {
                Decision::Wait(facts.deadline.map(|deadline| deadline.at))
            } else {
                Decision::Restart(Inhibitors::Honoured)
            }
        }
    }
}

atomos_error::error! {
    /// Why what a restart is decided by does not read: the settings, the
    /// reason of the version written.
    #[derive(Debug)]
    pub enum Error {
        /// The update's settings.
        #[error("the update's settings do not read")]
        Settings(#[source] crate::machine::Error),
        /// No `restart` line in them.
        #[error("the update's settings say no `restart`")]
        NoPolicy,
        /// The reason of the version written, which carries its deadline
        /// ([`crate::machine::Machine::waiting`]).
        #[error("the reason to start the machine again into the version written does not read")]
        Waiting(#[source] crate::machine::Error),
        /// No reason of a version written left: only the trial's, or none.
        #[error("no reason of a version written is left")]
        Unwritten,
    }
}

#[cfg(test)]
mod tests;
