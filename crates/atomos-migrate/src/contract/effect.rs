// SPDX-License-Identifier: Apache-2.0

//! What a reconciler asks of the world: effects, each fenced and written
//! against what was observed (atomos-migrations §2.7, "fenced effects").

use std::fmt;

use atomos_modulekit::migration::names::Generation;

use crate::contract::decision::Halt;
use crate::contract::identity::{Group, Incarnation, LeaseGeneration, PlanDigest, Unit, Version};
use crate::contract::time::Moment;

/// What every effect carries: the plan it was decided for and the lease it
/// was decided under -- the lease's generation and the incarnation it was
/// granted to. The world applies an effect only where its fence is the
/// plan and the lease as they stand, judged by the fence alone, as an API
/// server judges a write, so that a reconciler cut off, a delayed write or
/// a second administrator's run cannot apply an old decision; a reconciler
/// fences an effect by a lease only while it holds it, which the
/// invariants judge, not the world.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    /// The plan's digest.
    pub plan: PlanDigest,
    /// The lease's generation.
    pub lease: LeaseGeneration,
    /// The incarnation the lease was granted to: the one that decided.
    pub holder: Incarnation,
}

impl fmt::Display for Fence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.holder, self.lease)
    }
}

/// The condition a write is made under (optimistic concurrency, §2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precondition {
    /// The object is still at the version observed: a write against a
    /// world that moved on since it was read is refused.
    Version(Version),
    /// None: the write is made whatever the object's version. The world
    /// allows it, as Kubernetes does a write without a `resourceVersion`;
    /// whatever relies on it is exposed to every late observation.
    Unconditional,
}

impl fmt::Display for Precondition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => write!(formatter, "if {version}"),
            Self::Unconditional => formatter.write_str("unconditional"),
        }
    }
}

/// One effect asked of the world.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effect {
    /// The plan and lease it is fenced by.
    pub fence: Fence,
    /// What it does.
    pub action: Action,
}

/// What an effect does (§2.6, §2.7, §2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `unit` admitted to leave service until `until`, written against the
    /// table of admissions.
    Admit {
        /// The unit.
        unit: Unit,
        /// When the admission runs out.
        until: Moment,
        /// The condition on the table of admissions.
        precondition: Precondition,
    },
    /// The admission of `unit` given back before it migrated: it rejoins as
    /// it was (§2.7, "Released").
    Release {
        /// The unit.
        unit: Unit,
    },
    /// `unit` taken out of service: every role's isolation run.
    Isolate {
        /// The unit.
        unit: Unit,
        /// The condition on the unit.
        precondition: Precondition,
    },
    /// `unit`'s system moved to the generation `to`: written into its free
    /// slot, started, and judged by its own trial (`image.hop`).
    Hop {
        /// The unit.
        unit: Unit,
        /// The generation.
        to: Generation,
        /// The condition on the unit.
        precondition: Precondition,
    },
    /// `unit` brought back into service.
    Rejoin {
        /// The unit.
        unit: Unit,
        /// The condition on the unit.
        precondition: Precondition,
    },
    /// `group`'s effective generation raised to `to`: irreversible, and
    /// what unlocks its contracts and converts (§2.8).
    Finalise {
        /// The group.
        group: Group,
        /// The generation.
        to: Generation,
        /// The condition on the group.
        precondition: Precondition,
    },
    /// The rollout halted, as the world records it: whoever reconciles
    /// next sees it, and does nothing until the `rollout` right resumes
    /// it (decision 0096).
    Halt {
        /// Why.
        cause: Halt,
    },
    /// The plan's migration `migration` of `group` run, its mark on the
    /// group's data saying how far it came; run on a failed mark, it
    /// resumes.
    Run {
        /// The group.
        group: Group,
        /// The migration, by its place in the group's plan.
        migration: usize,
        /// The condition on the group.
        precondition: Precondition,
    },
}

impl Action {
    /// Whether the world does the effect again, applied a second time.
    /// Every action but [`Action::Run`] leaves the world as one did: a
    /// second admission of a unit admitted, an isolation of a unit
    /// isolated, a hop to the generation a unit runs, a finalisation to
    /// the generation a group has, a halt of a halted rollout. A
    /// migration's operations rewrite stored state, and only its mark makes
    /// a run safe to resume (rule 2): run twice, it rewrites twice.
    #[must_use]
    pub fn idempotent(self) -> bool {
        !matches!(self, Self::Run { .. })
    }
}

impl fmt::Display for Action {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admit {
                unit,
                until,
                precondition,
            } => write!(formatter, "admit {unit} until {until} {precondition}"),
            Self::Release { unit } => write!(formatter, "release {unit}"),
            Self::Isolate { unit, precondition } => {
                write!(formatter, "isolate {unit} {precondition}")
            }
            Self::Hop {
                unit,
                to,
                precondition,
            } => write!(formatter, "hop {unit} to {to} {precondition}"),
            Self::Rejoin { unit, precondition } => {
                write!(formatter, "rejoin {unit} {precondition}")
            }
            Self::Finalise {
                group,
                to,
                precondition,
            } => write!(formatter, "finalise {group} to {to} {precondition}"),
            Self::Halt { cause } => write!(formatter, "halt {cause}"),
            Self::Run {
                group,
                migration,
                precondition,
            } => write!(formatter, "run {group} m{migration} {precondition}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::migration::names::Generation;

    use super::{Action, Fence, Precondition};
    use crate::contract::decision::Halt;
    use crate::contract::identity::{
        Group, Incarnation, LeaseGeneration, PlanDigest, Unit, Version,
    };
    use crate::contract::time::Moment;

    /// Every action, once.
    fn every_action() -> [Action; 8] {
        let precondition = Precondition::Version(Version(2));
        [
            Action::Admit {
                unit: Unit(1),
                until: Moment::from_seconds(9),
                precondition,
            },
            Action::Release { unit: Unit(1) },
            Action::Isolate {
                unit: Unit(1),
                precondition,
            },
            Action::Hop {
                unit: Unit(1),
                to: Generation::of(&[2]),
                precondition,
            },
            Action::Rejoin {
                unit: Unit(1),
                precondition: Precondition::Unconditional,
            },
            Action::Finalise {
                group: Group(0),
                to: Generation::of(&[2]),
                precondition,
            },
            Action::Halt {
                cause: Halt::FellBack(Unit(1)),
            },
            Action::Run {
                group: Group(0),
                migration: 1,
                precondition,
            },
        ]
    }

    /// Verifies: REQ-MIGRATIONS-32. Technique: partition. Oracle: specification.
    #[test]
    fn a_migration_s_run_alone_is_done_again_when_applied_twice() {
        let idempotent: Vec<bool> = every_action()
            .iter()
            .map(|action| action.idempotent())
            .collect();
        assert_eq!(
            idempotent,
            [true, true, true, true, true, true, true, false]
        );
    }

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn each_action_is_written_with_its_subject_and_its_condition() {
        let written: Vec<String> = every_action().iter().map(ToString::to_string).collect();
        assert_eq!(
            written,
            [
                "admit u1 until 9 if v2",
                "release u1",
                "isolate u1 if v2",
                "hop u1 to 2 if v2",
                "rejoin u1 unconditional",
                "finalise g0 to 2 if v2",
                "halt fell-back u1",
                "run g0 m1 if v2",
            ]
        );
        // A fence says its holder and its generation, never the plan.
        let fence = Fence {
            plan: PlanDigest([7; 32]),
            lease: LeaseGeneration(3),
            holder: Incarnation(2),
        };
        assert_eq!(fence.to_string(), "i2 l3");
    }
}
