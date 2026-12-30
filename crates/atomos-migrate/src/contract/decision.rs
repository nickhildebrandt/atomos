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
/// It cannot be made without its limit, and its consequence is the one
/// §2.7's table declares for what it waits for
/// ([`Waiting::consequence`]): no wait has another. Its end is its
/// beginning and its limit: a reconciler that waits again for the same
/// thing begins the wait where the world says it began, so that no
/// incarnation moves a deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
    waiting: Waiting,
    since: Moment,
    limit: Limit,
}

impl Wait {
    /// The wait for `waiting`, begun at `since`, ending `limit` later with
    /// the consequence declared for it.
    #[must_use]
    pub fn new(waiting: Waiting, since: Moment, limit: Limit) -> Self {
        Self {
            waiting,
            since,
            limit,
        }
    }

    /// The wait for `waiting`, begun at `since` and ending at `until`, a
    /// deadline the world recorded itself -- an admission's end, which its
    /// grant wrote --, so that the deadline is in one place: its limit is
    /// the time between. A recorded end at or before the beginning has
    /// passed as the wait begins; it ends one second later, the least a
    /// limit is (decision 0051).
    #[must_use]
    pub fn ending(waiting: Waiting, since: Moment, until: Moment) -> Self {
        let seconds = until.since(since).as_secs().max(1);
        let limit = if seconds < 3600 {
            Limit::seconds(seconds)
        } else {
            Limit::long(seconds, "the window an admission's grant recorded")
        };
        Self::new(waiting, since, limit)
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
        self.waiting.consequence()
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
            self.consequence()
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
    /// A unit isolated, its hop begun before its admission ends, at the
    /// admission's own recorded end (the coordinator's ruling of
    /// 2026-12-30 on the review of M16.7's first part: until the hop
    /// begins nothing of the unit changed, so the admission is given back
    /// as §2.7's diagram draws it, not kept as §2.6 keeps a lease that ran
    /// out on a unit already migrating).
    Admission(Unit),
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

impl Waiting {
    /// What follows a wait for it that ends unmet: §2.7's table of waits,
    /// the one place it is declared.
    ///
    /// - The lease not granted: the rollout holds.
    /// - A unit down not repaired: the rollout holds; nothing is admitted in
    ///   its groups meanwhile (§2.6, "repair comes first").
    /// - A unit's isolation -- a node's drain, a `CloudNativePG` primary's
    ///   switchover, every role's primitive -- not verified: its admission
    ///   is given back and the primitive undone (uncordoned, the switchover
    ///   aborted and the primary kept), before anything changed; the
    ///   rollout holds.
    /// - A unit isolated whose hop has not begun when its admission ends:
    ///   the same, since nothing of it changed either.
    /// - An image hop not ended: the unit stays out and the rollout holds;
    ///   the device falls back by its own assessment within decision
    ///   0098's hour, and rejoins on its previous slot once it did.
    /// - A trial, the verification of the unit's next generation, not
    ///   ended: the same. Whether a step declared `compatible` or
    ///   `checkpointed` is undone at its end, as §2.7's verification row
    ///   says, is open: the executor's second part, which runs the steps,
    ///   decides it.
    /// - A rejoin, its catch-up among it, not verified: the unit stays
    ///   isolated and the rollout holds.
    /// - A group's observation window passed: that is what was waited for,
    ///   and the rollout proceeds.
    /// - A migration not completed: the rollout holds. Whether a migration
    ///   declaring `revert` or `restore` as its failure policy is undone
    ///   instead is open, the executor's second part's, which runs the
    ///   migrations.
    #[must_use]
    pub fn consequence(self) -> Consequence {
        match self {
            Self::Isolation(_) | Self::Admission(_) => Consequence::Release,
            Self::Window(_) => Consequence::Proceed,
            Self::Lease(_)
            | Self::Repair(_)
            | Self::Hop(_)
            | Self::Trial(_)
            | Self::Rejoin(_)
            | Self::Migration(..) => Consequence::Hold,
        }
    }
}

impl fmt::Display for Waiting {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lease(incarnation) => write!(formatter, "lease {incarnation}"),
            Self::Repair(unit) => write!(formatter, "repair {unit}"),
            Self::Isolation(unit) => write!(formatter, "isolation {unit}"),
            Self::Admission(unit) => write!(formatter, "admission {unit}"),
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

    /// Verifies: REQ-MIGRATIONS-74. Technique: boundary. Oracle: specification.
    ///
    /// A wait ending at a deadline the world recorded ends exactly there,
    /// its limit the time between, a long one with its reason past the
    /// hour's last second; a recorded end at or before its beginning is
    /// reached one second after it, the least a limit is.
    #[test]
    fn a_wait_to_a_recorded_deadline_ends_there_and_never_before_its_beginning() {
        let since = Moment::from_seconds(100);
        let waiting = Waiting::Admission(Unit(1));
        for seconds in [1, 300, 3599, 3600, 7200] {
            let until = Moment::from_seconds(100 + seconds);
            let wait = Wait::ending(waiting, since, until);
            assert_eq!((wait.since(), wait.until()), (since, until), "{seconds}");
            assert_eq!(wait.limit().why().is_some(), seconds >= 3600, "{seconds}");
            assert_eq!(wait.consequence(), Consequence::Release);
        }
        for until in [100, 40] {
            let wait = Wait::ending(waiting, since, Moment::from_seconds(until));
            assert_eq!(wait.until(), Moment::from_seconds(101), "{until}");
        }
    }

    /// Verifies: REQ-MIGRATIONS-74. Technique: partition. Oracle: specification.
    ///
    /// The specification: §2.7's table of waits.
    ///
    /// One wait of every kind: an isolation, and an isolated unit's hop not
    /// begun within its admission, alone give the admission back -- nothing
    /// changed --, a window alone ends in what was waited for, every other
    /// wait holds; and a wait says the consequence of its kind, whatever its
    /// limit.
    #[test]
    fn each_kind_of_wait_ends_unmet_with_the_consequence_its_table_row_declares() {
        let declared = [
            (Waiting::Lease(Incarnation(1)), Consequence::Hold),
            (Waiting::Repair(Unit(1)), Consequence::Hold),
            (Waiting::Isolation(Unit(1)), Consequence::Release),
            (Waiting::Admission(Unit(1)), Consequence::Release),
            (Waiting::Hop(Unit(1)), Consequence::Hold),
            (Waiting::Trial(Unit(1)), Consequence::Hold),
            (Waiting::Rejoin(Unit(1)), Consequence::Hold),
            (Waiting::Window(Group(1)), Consequence::Proceed),
            (Waiting::Migration(Group(1), 0), Consequence::Hold),
        ];
        for (waiting, consequence) in declared {
            assert_eq!(waiting.consequence(), consequence, "{waiting}");
            for limit in [Limit::seconds(1), Limit::minutes(59)] {
                let wait = Wait::new(waiting, Moment::START, limit);
                assert_eq!(wait.consequence(), consequence, "{wait}");
            }
        }
    }

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn each_waiting_state_and_halt_is_written_by_its_name_and_subject() {
        let written: Vec<String> = [
            Waiting::Lease(Incarnation(3)),
            Waiting::Repair(Unit(2)),
            Waiting::Isolation(Unit(2)),
            Waiting::Admission(Unit(2)),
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
                "admission u2",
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
