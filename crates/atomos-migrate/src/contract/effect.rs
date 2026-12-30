// SPDX-License-Identifier: Apache-2.0

//! What a reconciler asks of the world: effects, each fenced and written
//! against what was observed (atomos-migrations §2.7, "fenced effects").

use std::fmt;

use atomos_modulekit::migration::names::Generation;

use crate::contract::decision::Halt;
use crate::contract::identity::{Group, Incarnation, LeaseGeneration, PlanDigest, Unit, Version};
use crate::contract::observation::Lease;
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

impl Precondition {
    /// Whether it holds of an object at `version`.
    #[must_use]
    pub fn holds(self, version: Version) -> bool {
        match self {
            Self::Version(expected) => expected == version,
            Self::Unconditional => true,
        }
    }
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
    /// The condition it is written under, where it names an object: none
    /// for a release, given back whatever the admissions' version, and a
    /// halt, which only ever holds the rollout.
    #[must_use]
    pub fn precondition(self) -> Option<Precondition> {
        match self {
            Self::Admit { precondition, .. }
            | Self::Isolate { precondition, .. }
            | Self::Hop { precondition, .. }
            | Self::Rejoin { precondition, .. }
            | Self::Finalise { precondition, .. }
            | Self::Run { precondition, .. } => Some(precondition),
            Self::Release { .. } | Self::Halt { .. } => None,
        }
    }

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

/// Why a store refuses an effect: its fence is not the plan and the lease
/// as they stand, or its precondition does not hold of the object as it is
/// (§2.7, "fenced effects"; optimistic concurrency).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// It was fenced by another plan.
    OtherPlan,
    /// Its fence is not the lease as it stands: another generation,
    /// another holder, or no lease granted.
    StaleLease,
    /// The object moved on since the version it was written against, or
    /// is at none.
    Precondition,
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OtherPlan => "other-plan",
            Self::StaleLease => "stale-lease",
            Self::Precondition => "precondition",
        })
    }
}

/// The plan and the lease as they stand where an effect is written: what
/// [`write()`] judges every effect's fence by, the one judgement every store
/// makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    /// The digest of the plan the store carries out.
    pub plan: PlanDigest,
    /// The rollout's lease as it was granted last, where it was.
    pub lease: Option<Lease>,
}

impl Standing {
    /// Whether `fence` is the plan and the lease as they stand: the plan's
    /// digest, the generation granted last and the incarnation it was
    /// granted to, judged by the fence alone.
    ///
    /// # Errors
    ///
    /// [`Refusal::OtherPlan`] for a fence of another plan, else
    /// [`Refusal::StaleLease`] for one of another lease, or where none was
    /// granted.
    pub(crate) fn fenced(self, fence: Fence) -> Result<(), Refusal> {
        if fence.plan != self.plan {
            return Err(Refusal::OtherPlan);
        }
        match self.lease {
            Some(lease) if lease.generation == fence.lease && lease.holder == fence.holder => {
                Ok(())
            }
            _ => Err(Refusal::StaleLease),
        }
    }
}

/// An effect a store judged admissible: made by [`write()`]'s judgement
/// alone, so that a store's [`Store::apply`] is handed no effect that
/// judgement did not admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judged(Effect);

impl Judged {
    /// The effect.
    #[must_use]
    pub fn effect(self) -> Effect {
        self.0
    }
}

/// Where the effects of a rollout are written under their fence and their
/// precondition (§2.7): the Kubernetes API server, by the
/// `resourceVersion` (the cluster controller, roadmap M16.8), a PostgreSQL
/// table, by a conditional update, a device, by its one writer connection,
/// and the simulation's world.
///
/// A store says the plan and the lease as they stand and the version of
/// the object an action names, and applies what was judged; [`write()`], a
/// function no store can replace, judges the effect by them -- its fence
/// first, then its precondition -- and has it applied whole, or refuses it
/// unchanged, so that a reconciler cut off, a delayed write or a second
/// administrator's run never applies an old decision. A store keeps the
/// three as one
/// transaction: nothing else writes between the judgement and the
/// application, and one whose objects others change meanwhile -- an API
/// server -- makes the judgement again where the write lands, by the
/// precondition it sends.
pub trait Store {
    /// What an applied effect gives back.
    type Applied;
    /// What a refused or failed effect says.
    type Error: From<Refusal>;

    /// The plan and the lease as they stand.
    fn standing(&self) -> Standing;

    /// The version of the object `action` is written to, as it is now;
    /// none where it names no object with a version.
    ///
    /// # Errors
    ///
    /// Where the object cannot be read: a unit that does not answer.
    fn version(&self, action: Action) -> Result<Option<Version>, Self::Error>;

    /// The judged effect applied.
    ///
    /// # Errors
    ///
    /// Where the store fails to apply it.
    fn apply(&mut self, judged: Judged) -> Result<Self::Applied, Self::Error>;
}

/// `effect` written to `store`: judged by its fence first, once, then by
/// its precondition against its object's version as the store reads it
/// now -- none where the object has none --, and applied where both hold.
/// The one way an effect reaches a store's [`Store::apply`].
///
/// # Errors
///
/// [`Refusal::OtherPlan`] for a fence of another plan, else
/// [`Refusal::StaleLease`] for one of another lease or where none was
/// granted, else what reading the object says, else
/// [`Refusal::Precondition`] where the effect names a version the object
/// is not at; or what applying it says.
pub fn write<S: Store + ?Sized>(store: &mut S, effect: Effect) -> Result<S::Applied, S::Error> {
    store.standing().fenced(effect.fence)?;
    let version = store.version(effect.action)?;
    let holds = match (effect.action.precondition(), version) {
        (None | Some(Precondition::Unconditional), _) => true,
        (Some(precondition), Some(version)) => precondition.holds(version),
        (Some(Precondition::Version(_)), None) => false,
    };
    if !holds {
        return Err(Refusal::Precondition.into());
    }
    store.apply(Judged(effect))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::migration::names::Generation;
    use atomos_testkit::decision_table::{Condition, judge};
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Action, Effect, Fence, Judged, Precondition, Refusal, Standing, Store, write};
    use crate::contract::decision::Halt;
    use crate::contract::identity::{
        Group, Incarnation, LeaseGeneration, PlanDigest, Unit, Version,
    };
    use crate::contract::observation::Lease;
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

    /// The plan of the tests.
    const PLAN: PlanDigest = PlanDigest([7; 32]);

    /// The lease of generation `generation`, granted to `holder`.
    fn lease(holder: u64, generation: u64) -> Lease {
        Lease {
            holder: Incarnation(holder),
            generation: LeaseGeneration(generation),
        }
    }

    /// `action` fenced by `plan` and the lease of `holder` and
    /// `generation`.
    fn fenced(plan: PlanDigest, holder: u64, generation: u64, action: Action) -> Effect {
        Effect {
            fence: Fence {
                plan,
                lease: LeaseGeneration(generation),
                holder: Incarnation(holder),
            },
            action,
        }
    }

    /// A store at one standing whose object is at `version`, applying
    /// what it is handed as it is.
    #[derive(Debug)]
    struct Fixed {
        standing: Standing,
        version: Option<Version>,
    }

    impl Store for Fixed {
        type Applied = Effect;
        type Error = Refusal;

        fn standing(&self) -> Standing {
            self.standing
        }

        fn version(&self, _: Action) -> Result<Option<Version>, Refusal> {
            Ok(self.version)
        }

        fn apply(&mut self, judged: Judged) -> Result<Effect, Refusal> {
            Ok(judged.effect())
        }
    }

    /// `effect` written to a store at `standing` whose object is at
    /// `version`.
    fn written(
        standing: Standing,
        effect: Effect,
        version: Option<Version>,
    ) -> Result<Effect, Refusal> {
        write(&mut Fixed { standing, version }, effect)
    }

    /// Verifies: REQ-MIGRATIONS-32. Technique: partition. Oracle: specification.
    #[test]
    fn a_precondition_holds_of_its_version_alone_and_none_of_any() {
        assert!(Precondition::Version(Version(3)).holds(Version(3)));
        assert!(!Precondition::Version(Version(3)).holds(Version(4)));
        assert!(Precondition::Unconditional.holds(Version(4)));
        // Every action names its object's condition but a release and a
        // halt.
        let named: Vec<bool> = every_action()
            .iter()
            .map(|action| action.precondition().is_some())
            .collect();
        assert_eq!(named, [true, false, true, true, true, true, false, true]);
        assert_eq!(
            every_action()[4].precondition(),
            Some(Precondition::Unconditional)
        );
    }

    /// Verifies: REQ-MIGRATIONS-75. Technique: decision-table. Oracle: specification.
    ///
    /// Every rule of the judgement's table -- the plan the fence names, the
    /// lease granted or not, the fence's generation before, at and after
    /// the one granted, its holder, the action's condition, and the
    /// object's version -- judged once by the store's judgement and once by
    /// the requirement: another plan is refused as such, else a fence that
    /// is not the lease granted last, to the holder it names, as stale, else
    /// a version named that the object is not at; and every condition
    /// decides some pair of rules alone.
    #[test]
    fn the_judgement_of_an_effect_follows_its_table_rule_by_rule() {
        let conditions = [
            Condition {
                name: "plan",
                levels: &["this", "another"],
            },
            Condition {
                name: "lease",
                levels: &["granted", "none"],
            },
            Condition {
                name: "generation",
                levels: &["older", "granted", "newer"],
            },
            Condition {
                name: "holder",
                levels: &["granted", "another"],
            },
            Condition {
                name: "condition",
                levels: &["none", "unconditional", "at 3", "at 4"],
            },
            Condition {
                name: "object",
                levels: &["at 3", "none"],
            },
        ];
        let verdict = |rule: &[usize]| {
            let standing = Standing {
                plan: PLAN,
                lease: (rule[1] == 0).then(|| lease(2, 5)),
            };
            let plan = if rule[0] == 0 {
                PLAN
            } else {
                PlanDigest([8; 32])
            };
            let action = match rule[4] {
                0 => Action::Release { unit: Unit(1) },
                1 => Action::Rejoin {
                    unit: Unit(1),
                    precondition: Precondition::Unconditional,
                },
                level => Action::Rejoin {
                    unit: Unit(1),
                    precondition: Precondition::Version(Version(if level == 2 { 3 } else { 4 })),
                },
            };
            let effect = fenced(plan, [2, 1][rule[3]], [4, 5, 6][rule[2]], action);
            let version = (rule[5] == 0).then_some(Version(3));
            written(standing, effect, version).map(|_| ())
        };
        let specification = |rule: &[usize]| {
            if rule[0] != 0 {
                Err(Refusal::OtherPlan)
            } else if rule[1] != 0 || rule[2] != 1 || rule[3] != 0 {
                Err(Refusal::StaleLease)
            } else if rule[4] >= 2 && (rule[4] == 3 || rule[5] != 0) {
                Err(Refusal::Precondition)
            } else {
                Ok(())
            }
        };
        let judged = judge(&conditions, verdict, specification);
        let judged = judged.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(judged.rules(), 192);
        assert_eq!(judged.pairs().map(|pairs| pairs.len()).ok(), Some(6));
    }

    /// Verifies: REQ-MIGRATIONS-75. Technique: partition. Oracle: specification.
    ///
    /// The specification: §2.7, "fenced effects".
    ///
    /// Partition of a fence: the plan and the lease as they stand; another
    /// plan; another generation; another holder; no lease granted. Then of
    /// a precondition: at the version, at another, at none, unconditional,
    /// and an action that names none.
    #[test]
    fn a_store_admits_an_effect_of_its_plan_and_lease_whose_precondition_holds_alone() {
        let standing = Standing {
            plan: PLAN,
            lease: Some(lease(2, 5)),
        };
        let isolate = |precondition| Action::Isolate {
            unit: Unit(1),
            precondition,
        };
        let at = isolate(Precondition::Version(Version(9)));
        let current = fenced(PLAN, 2, 5, at);
        assert_eq!(written(standing, current, Some(Version(9))), Ok(current));
        let fences = [
            (fenced(PlanDigest([8; 32]), 2, 5, at), Refusal::OtherPlan),
            (fenced(PLAN, 2, 4, at), Refusal::StaleLease),
            (fenced(PLAN, 2, 6, at), Refusal::StaleLease),
            (fenced(PLAN, 1, 5, at), Refusal::StaleLease),
        ];
        for (effect, refusal) in fences {
            assert_eq!(
                standing.fenced(effect.fence),
                Err(refusal),
                "{}",
                effect.fence
            );
            assert_eq!(written(standing, effect, Some(Version(9))), Err(refusal));
        }
        // Another plan is said before a lease: the plan is judged first.
        let ungranted = Standing {
            plan: PLAN,
            lease: None,
        };
        assert_eq!(ungranted.fenced(current.fence), Err(Refusal::StaleLease));
        assert_eq!(
            ungranted.fenced(fenced(PlanDigest([8; 32]), 2, 5, at).fence),
            Err(Refusal::OtherPlan)
        );
        // The precondition, under the fence as it stands.
        assert_eq!(
            written(standing, current, Some(Version(10))),
            Err(Refusal::Precondition)
        );
        assert_eq!(written(standing, current, None), Err(Refusal::Precondition));
        let unconditional = fenced(PLAN, 2, 5, isolate(Precondition::Unconditional));
        assert!(written(standing, unconditional, None).is_ok());
        let release = fenced(PLAN, 2, 5, Action::Release { unit: Unit(1) });
        assert!(written(standing, release, Some(Version(1))).is_ok());
        assert_eq!(
            [
                Refusal::OtherPlan,
                Refusal::StaleLease,
                Refusal::Precondition
            ]
            .map(|refusal| refusal.to_string()),
            ["other-plan", "stale-lease", "precondition"]
        );
    }

    /// A store of one unit's version, which counts what it applied.
    #[derive(Debug)]
    struct OneUnit {
        standing: Standing,
        version: Option<Version>,
        applied: Vec<Effect>,
    }

    /// What the test store refuses: the judgement's refusal, or a unit
    /// that does not answer.
    #[derive(Debug, PartialEq, Eq)]
    enum Refused {
        Judged(Refusal),
        Unreachable,
    }

    impl From<Refusal> for Refused {
        fn from(refusal: Refusal) -> Self {
            Self::Judged(refusal)
        }
    }

    impl Store for OneUnit {
        type Applied = usize;
        type Error = Refused;

        fn standing(&self) -> Standing {
            self.standing
        }

        fn version(&self, action: Action) -> Result<Option<Version>, Refused> {
            match action {
                Action::Release { .. } => Ok(None),
                _ => self.version.map(Some).ok_or(Refused::Unreachable),
            }
        }

        fn apply(&mut self, judged: Judged) -> Result<usize, Refused> {
            self.applied.push(judged.effect());
            self.version = self.version.map(|version| Version(version.0 + 1));
            Ok(self.applied.len())
        }
    }

    /// Verifies: REQ-MIGRATIONS-75. Technique: state-transition. Oracle: specification.
    ///
    /// The specification: §2.7, "fenced effects".
    ///
    /// A store writes an effect whose fence and precondition hold and
    /// moves its object on, so that the same effect written again is
    /// refused by its precondition; a fence is judged before the object is
    /// read, so that a stale effect is refused as stale even of a unit that
    /// does not answer.
    #[test]
    fn a_store_writes_what_its_judgement_admits_and_refuses_the_rest_unchanged() {
        let mut store = OneUnit {
            standing: Standing {
                plan: PLAN,
                lease: Some(lease(1, 1)),
            },
            version: Some(Version(3)),
            applied: Vec::new(),
        };
        let hop = Action::Hop {
            unit: Unit(1),
            to: Generation::of(&[2]),
            precondition: Precondition::Version(Version(3)),
        };
        assert_eq!(write(&mut store, fenced(PLAN, 1, 1, hop)), Ok(1));
        assert_eq!(
            write(&mut store, fenced(PLAN, 1, 1, hop)),
            Err(Refused::Judged(Refusal::Precondition))
        );
        store.version = None;
        assert_eq!(
            write(&mut store, fenced(PLAN, 1, 1, hop)),
            Err(Refused::Unreachable)
        );
        assert_eq!(
            write(&mut store, fenced(PLAN, 1, 0, hop)),
            Err(Refused::Judged(Refusal::StaleLease))
        );
        let release = Action::Release { unit: Unit(1) };
        assert_eq!(write(&mut store, fenced(PLAN, 1, 1, release)), Ok(2));
        assert_eq!(store.applied.len(), 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MIGRATIONS-75. Technique: property. Oracle: specification.
        ///
        /// The specification: §2.7, "fenced effects".
        ///
        /// Whatever the lease as it stands and whatever fence an effect
        /// carries: it is applied only where the fence is the plan's digest
        /// and the generation granted last to the holder it names -- never
        /// under an older generation or another plan's digest.
        #[test]
        fn an_effect_of_an_older_generation_or_another_plan_is_never_applied(
            granted in 2..1_000_u64,
            holder in 0..4_u64,
            offset in 0..=4_u64,
            other_holder in proptest::bool::ANY,
            other_plan in proptest::bool::ANY,
        ) {
            // The fence's generation two before the granted one to two
            // after, its holder the lease's or another.
            let fence_generation = granted + offset - 2;
            let fence_holder = if other_holder { holder + 1 } else { holder };
            let mut store = OneUnit {
                standing: Standing { plan: PLAN, lease: Some(lease(holder, granted)) },
                version: Some(Version(1)),
                applied: Vec::new(),
            };
            let plan = if other_plan { PlanDigest([1; 32]) } else { PLAN };
            let rejoin = Action::Rejoin {
                unit: Unit(1),
                precondition: Precondition::Version(Version(1)),
            };
            let written = write(&mut store, fenced(plan, fence_holder, fence_generation, rejoin));
            let current = !other_plan && fence_generation == granted && fence_holder == holder;
            prop_assert_eq!(written.is_ok(), current);
            prop_assert_eq!(store.applied.len(), usize::from(current));
            if fence_generation < granted || other_plan {
                prop_assert_eq!(store.applied.len(), 0);
            }
        }
    }
}
