// SPDX-License-Identifier: Apache-2.0

//! What a reconciler decides, and the waits it decides to make.

use std::fmt;

use atomos_modulekit::limit::Limit;

use crate::contract::effect::Effect;
use crate::contract::identity::{Group, Incarnation, Unit};
use crate::contract::time::Moment;

/// What a reconciler decides from one observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Take the rollout's lease: nothing can be fenced before the world
    /// grants it, and this is waited for.
    Acquire(Wait),
    /// The effects to apply, in order, and what is then waited for. The
    /// world may take the reconciler down between any two of them.
    Act {
        /// The effects.
        effects: Vec<Effect>,
        /// What is waited for after them.
        waits: Vec<Wait>,
    },
    /// The plan is carried out: every group finalised, every migration
    /// marked done.
    Complete,
    /// The rollout holds, as the world records ([`Action::Halt`]), or a
    /// reconciler that cannot write holds it alone (its lease never
    /// granted): the fleet stays where it is, a supported mixed state,
    /// until an act of the `rollout` right (decision 0096) resumes it.
    ///
    /// [`Action::Halt`]: crate::contract::Action::Halt
    Halt(Halt),
}

/// Why a rollout holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    /// A wait reached its limit, and its consequence holds the rollout.
    Expired(Waiting),
    /// A unit's trial failed and it fell back by its own assessment
    /// (§2.7: the rollout halts).
    FellBack(Unit),
}

impl fmt::Display for Halt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired(waiting) => write!(formatter, "expired {waiting}"),
            Self::FellBack(unit) => write!(formatter, "fell-back {unit}"),
        }
    }
}

/// A wait: what is waited for, when it ends, and what follows if it ends
/// unmet (decision 0051; §2.7, "every wait has a deadline").
///
/// It cannot be made without its limit and its consequence, and its end
/// is its beginning and its limit: a reconciler that waits again for the
/// same thing begins the wait where the world says it began, so that no
/// incarnation moves a deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
    waiting: Waiting,
    since: Moment,
    limit: Limit,
    consequence: Consequence,
}

impl Wait {
    /// The wait for `waiting`, begun at `since`, ending `limit` later with
    /// `consequence`.
    #[must_use]
    pub fn new(waiting: Waiting, since: Moment, limit: Limit, consequence: Consequence) -> Self {
        Self {
            waiting,
            since,
            limit,
            consequence,
        }
    }

    /// What is waited for.
    #[must_use]
    pub fn waiting(&self) -> Waiting {
        self.waiting
    }

    /// When the wait began, as the world says.
    #[must_use]
    pub fn since(&self) -> Moment {
        self.since
    }

    /// Its limit.
    #[must_use]
    pub fn limit(&self) -> Limit {
        self.limit
    }

    /// When it ends.
    #[must_use]
    pub fn until(&self) -> Moment {
        self.since.after(self.limit)
    }

    /// What follows if it ends unmet.
    #[must_use]
    pub fn consequence(&self) -> Consequence {
        self.consequence
    }
}

impl fmt::Display for Wait {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} since {} until {} then {}",
            self.waiting,
            self.since,
            self.until(),
            self.consequence
        )
    }
}

/// What a reconciler waits for: a named state, never a silent loop
/// (§2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Waiting {
    /// The rollout's lease granted to an incarnation: each waits for its
    /// own, from its own start.
    Lease(Incarnation),
    /// A unit that does not answer back: nothing is admitted in a group of
    /// it meanwhile (§2.6, "repair comes first").
    Repair(Unit),
    /// A unit's isolation verified.
    Isolation(Unit),
    /// A unit's next generation written and started.
    Hop(Unit),
    /// A unit's trial ended, blessed or fallen back.
    Trial(Unit),
    /// A unit's rejoining verified.
    Rejoin(Unit),
    /// A group's observation window passed (§2.8).
    Window(Group),
    /// A group's migration, by its place in the group's plan, completed.
    Migration(Group, usize),
}

impl fmt::Display for Waiting {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lease(incarnation) => write!(formatter, "lease {incarnation}"),
            Self::Repair(unit) => write!(formatter, "repair {unit}"),
            Self::Isolation(unit) => write!(formatter, "isolation {unit}"),
            Self::Hop(unit) => write!(formatter, "hop {unit}"),
            Self::Trial(unit) => write!(formatter, "trial {unit}"),
            Self::Rejoin(unit) => write!(formatter, "rejoin {unit}"),
            Self::Window(group) => write!(formatter, "window {group}"),
            Self::Migration(group, migration) => {
                write!(formatter, "migration {group} m{migration}")
            }
        }
    }
}

/// What follows a wait that ends unmet (§2.7's table of waits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Consequence {
    /// The unit's admission is given back -- before it migrated, nothing
    /// changed, and it rejoins as it was -- and the rollout holds.
    Release,
    /// The rollout holds; a unit out of service stays out and keeps its
    /// budget consumed, to be fixed forward.
    Hold,
    /// The wait's end is what was waited for: the rollout goes on (an
    /// observation window).
    Proceed,
}

impl fmt::Display for Consequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Release => "release",
            Self::Hold => "hold",
            Self::Proceed => "proceed",
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::limit::Limit;

    use super::{Consequence, Halt, Wait, Waiting};
    use crate::contract::identity::{Group, Incarnation, Unit};
    use crate::contract::time::Moment;

    /// Verifies: REQ-MIGRATIONS-31. Technique: boundary. Oracle: specification.
    #[test]
    fn a_wait_ends_its_limit_after_it_began_with_its_consequence() {
        let wait = Wait::new(
            Waiting::Isolation(Unit(2)),
            Moment::from_seconds(60),
            Limit::minutes(5),
            Consequence::Release,
        );
        assert_eq!(wait.waiting(), Waiting::Isolation(Unit(2)));
        assert_eq!(wait.since(), Moment::from_seconds(60));
        assert_eq!(wait.limit(), Limit::minutes(5));
        assert_eq!(wait.until(), Moment::from_seconds(360));
        assert_eq!(wait.consequence(), Consequence::Release);
        assert_eq!(
            wait.to_string(),
            "isolation u2 since 60 until 360 then release"
        );
    }

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn each_waiting_state_and_halt_is_written_by_its_name_and_subject() {
        let written: Vec<String> = [
            Waiting::Lease(Incarnation(3)),
            Waiting::Repair(Unit(2)),
            Waiting::Isolation(Unit(2)),
            Waiting::Hop(Unit(2)),
            Waiting::Trial(Unit(2)),
            Waiting::Rejoin(Unit(2)),
            Waiting::Window(Group(1)),
            Waiting::Migration(Group(1), 3),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            written,
            [
                "lease i3",
                "repair u2",
                "isolation u2",
                "hop u2",
                "trial u2",
                "rejoin u2",
                "window g1",
                "migration g1 m3",
            ]
        );
        assert_eq!(
            [
                Consequence::Release,
                Consequence::Hold,
                Consequence::Proceed
            ]
            .map(|c| c.to_string()),
            ["release", "hold", "proceed"]
        );
        assert_eq!(
            Halt::Expired(Waiting::Lease(Incarnation(1))).to_string(),
            "expired lease i1"
        );
        assert_eq!(Halt::FellBack(Unit(4)).to_string(), "fell-back u4");
    }
}
