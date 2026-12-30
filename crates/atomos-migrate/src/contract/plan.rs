// SPDX-License-Identifier: Apache-2.0

//! The part of the signed plan a reconciler carries out.
//!
//! The planner (roadmap M16.2) composes it from the declarations and the
//! observed fleet; its rendering, digest and approvals are M9.16's. What a
//! reconciler reads of it is here: the generation every unit moves to,
//! the groups with their members and budgets, each group's declared
//! migrations, and the limits every wait is bounded by (decision 0051).

use atomos_modulekit::limit::Limit;
use atomos_modulekit::migration::declaration::{Migration, Phase};
use atomos_modulekit::migration::names::Generation;

use crate::contract::decision::{Wait, Waiting};
use crate::contract::identity::{Group, Incarnation, PlanDigest, Unit};
use crate::contract::time::Moment;

/// The plan a rollout carries out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Its digest, which fences every effect.
    pub digest: PlanDigest,
    /// The binary generation every unit moves to, unit by unit, and every
    /// group is finalised at.
    pub target: Generation,
    /// Every unit, each a member of at least one group.
    pub units: Vec<Unit>,
    /// Every group, in the order the plan rolls them.
    pub groups: Vec<GroupPlan>,
    /// What every wait is bounded by.
    pub limits: Limits,
}

impl Plan {
    /// The plan of `group`, where it has one.
    #[must_use]
    pub fn group(&self, group: Group) -> Option<&GroupPlan> {
        self.groups.iter().find(|plan| plan.group == group)
    }

    /// Every group `unit` is a member of: every budget it counts in.
    pub fn groups_of(&self, unit: Unit) -> impl Iterator<Item = &GroupPlan> {
        self.groups
            .iter()
            .filter(move |plan| plan.members.contains(&unit))
    }

    /// The wait of `incarnation`, started at `since`, for the rollout's
    /// lease: a lease not granted within its limit holds the rollout.
    #[must_use]
    pub fn lease_wait(&self, incarnation: Incarnation, since: Moment) -> Wait {
        Wait::new(Waiting::Lease(incarnation), since, self.limits.lease)
    }

    /// The wait for `waiting`, begun at `since`, bounded by the plan's
    /// limit for it and ending unmet with the consequence declared for it
    /// (§2.7's table of waits). None for a migration the plan does not
    /// declare, and for an admission, which ends where its grant recorded
    /// ([`Wait::ending`]).
    #[must_use]
    pub fn wait(&self, waiting: Waiting, since: Moment) -> Option<Wait> {
        Some(Wait::new(waiting, since, self.limit(waiting)?))
    }

    /// The limit the plan bounds a wait for `waiting` by: one per kind of
    /// wait, a migration's the sum of its steps'. None for a migration the
    /// plan does not declare, and for an admission, whose end its grant
    /// recorded.
    #[must_use]
    pub fn limit(&self, waiting: Waiting) -> Option<Limit> {
        let limits = self.limits;
        match waiting {
            Waiting::Lease(_) => Some(limits.lease),
            Waiting::Repair(_) => Some(limits.repair),
            Waiting::Isolation(_) => Some(limits.isolation),
            // An admission ends where its grant recorded it, no limit of
            // the plan's: `Wait::ending`.
            Waiting::Admission(_) => None,
            Waiting::Hop(_) => Some(limits.hop),
            Waiting::Trial(_) => Some(limits.trial),
            Waiting::Rejoin(_) => Some(limits.rejoin),
            Waiting::Window(_) => Some(limits.window),
            Waiting::Migration(group, index) => self.group(group)?.limit(index),
        }
    }
}

/// One group of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPlan {
    /// The group.
    pub group: Group,
    /// Its members.
    pub members: Vec<Unit>,
    /// How many of its members may be out of service for the plan at once:
    /// derived by the planner from the group's redundancy (§2.6), never
    /// written by a person.
    pub budget: u32,
    /// The declared migrations of its state, in the order they run: the
    /// expands before its first member leaves service, the contracts and
    /// converts after its finalisation (§2.5, point 3).
    pub migrations: Vec<Migration>,
}

impl GroupPlan {
    /// The places of its expands, in order, each with its limit.
    pub fn expands(&self) -> impl Iterator<Item = (usize, Limit)> + '_ {
        self.places(true)
    }

    /// The places of its contracts and converts, in order, each with its
    /// limit: what waits for its finalisation.
    pub fn after_finalisation(&self) -> impl Iterator<Item = (usize, Limit)> + '_ {
        self.places(false)
    }

    /// The places of its expands, or of the rest, with their limits.
    fn places(&self, expands: bool) -> impl Iterator<Item = (usize, Limit)> + '_ {
        self.migrations
            .iter()
            .enumerate()
            .filter(move |(_, migration)| {
                (migration.declaration().phase == Phase::Expand) == expands
            })
            .filter_map(|(index, _)| Some((index, self.limit(index)?)))
    }

    /// How long the migration at `index` may take: the sum of its steps'
    /// limits (decision 0051), where it is one of the group's.
    #[must_use]
    pub fn limit(&self, index: usize) -> Option<Limit> {
        let migration = self.migrations.get(index)?;
        let mut steps = migration.declaration().steps.iter();
        let first = steps.next()?.limit;
        Some(steps.fold(first, |limit, step| limit.and(step.limit.duration())))
    }
}

/// What the waits of a rollout are bounded by (decision 0051; §2.7's
/// table of waits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The rollout's lease taken.
    pub lease: Limit,
    /// An admission, from its grant to the unit's rejoining: the window
    /// the unit is out of service in.
    pub admission: Limit,
    /// A group below its redundancy repaired before anything is admitted
    /// in it (§2.6, "repair comes first").
    pub repair: Limit,
    /// A unit's isolation, its drain among it.
    pub isolation: Limit,
    /// A unit's next generation written and started.
    pub hop: Limit,
    /// A unit's trial of its new generation, to its blessing or its
    /// fallback (decision 0098).
    pub trial: Limit,
    /// A unit's rejoining verified.
    pub rejoin: Limit,
    /// The observation window after a group's last member, before its
    /// finalisation (§2.8).
    pub window: Limit,
    /// The most an observation is late when it reaches the reconciler.
    pub observation: Limit,
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::migration::declaration::{
        Basis, CostModel, Declaration, FailurePolicy, GroupKind, Impact, Migration, MigrationStep,
        Operation, Phase, Reversibility, Scope, Shape, Trigger,
    };
    use atomos_modulekit::migration::names::{Generation, Name};

    use super::{GroupPlan, Limits, Plan};
    use crate::contract::decision::{Consequence, Waiting};
    use crate::contract::identity::{Group, Incarnation, PlanDigest, Unit};
    use crate::contract::time::Moment;

    /// A collective migration of the replicas in `phase`, of two steps.
    fn migration(name: &'static str, phase: Phase) -> Migration {
        let members = NonZeroU32::new(2).unwrap_or(NonZeroU32::MIN);
        let declaration = Declaration {
            from: Generation::of(&[1]),
            to: Generation::of(&[2]),
            name: Name::new(name),
            trigger: Trigger::Version,
            scope: Scope::Group {
                kind: GroupKind::Replicas,
                members,
            },
            shape: Shape::Collective { exclusive: false },
            phase,
            reversibility: Reversibility::Compatible,
            preconditions: Vec::new(),
            steps: vec![
                MigrationStep {
                    operation: Operation::S3Recode,
                    limit: Limit::minutes(2),
                },
                MigrationStep {
                    operation: Operation::S3Recode,
                    limit: Limit::seconds(30),
                },
            ],
            verification: Vec::new(),
            impact: Impact::Pause(CostModel::new(1, 2, Basis::Modelled)),
            on_failure: FailurePolicy::Hold,
        };
        match Migration::declare(Name::new("store"), declaration) {
            Ok(migration) => migration,
            Err(refusal) => panic!("{refusal:?}"),
        }
    }

    fn plan() -> Plan {
        Plan {
            digest: PlanDigest([0; 32]),
            target: Generation::of(&[2]),
            units: vec![Unit(0), Unit(1), Unit(2)],
            groups: vec![
                GroupPlan {
                    group: Group(0),
                    members: vec![Unit(0), Unit(1)],
                    budget: 1,
                    migrations: vec![
                        migration("widen", Phase::Expand),
                        migration("narrow", Phase::Contract { completes: None }),
                        migration("convert", Phase::Convert),
                        migration("index", Phase::Expand),
                    ],
                },
                GroupPlan {
                    group: Group(1),
                    members: vec![Unit(1), Unit(2)],
                    budget: 1,
                    migrations: Vec::new(),
                },
            ],
            limits: Limits {
                lease: Limit::seconds(30),
                admission: Limit::minutes(30),
                repair: Limit::minutes(20),
                isolation: Limit::minutes(5),
                hop: Limit::minutes(5),
                trial: Limit::minutes(15),
                rejoin: Limit::minutes(5),
                window: Limit::minutes(10),
                observation: Limit::seconds(20),
            },
        }
    }

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_s_expands_come_before_its_roll_and_the_rest_after_its_finalisation() {
        let plan = plan();
        let group = &plan.groups[0];
        // Partition: an expand, a contract, a convert; declared out of
        // phase order, kept in declared order within each.
        let places = |places: Vec<(usize, Limit)>| {
            places
                .into_iter()
                .map(|(place, _)| place)
                .collect::<Vec<_>>()
        };
        assert_eq!(places(group.expands().collect()), [0, 3]);
        assert_eq!(places(group.after_finalisation().collect()), [1, 2]);
        // Each with the sum of its steps' limits.
        assert!(
            group
                .expands()
                .all(|(_, limit)| limit == Limit::seconds(150))
        );
        assert_eq!(
            plan.group(Group(1)).map(|group| group.members.len()),
            Some(2)
        );
        assert_eq!(plan.group(Group(7)), None);
    }

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_counts_in_the_budget_of_every_group_it_is_a_member_of() {
        let plan = plan();
        let groups = |unit| {
            plan.groups_of(unit)
                .map(|group| group.group)
                .collect::<Vec<_>>()
        };
        assert_eq!(groups(Unit(0)), [Group(0)]);
        assert_eq!(groups(Unit(1)), [Group(0), Group(1)]);
        assert_eq!(groups(Unit(2)), [Group(1)]);
    }

    /// Verifies: REQ-MIGRATIONS-31. Technique: boundary. Oracle: specification.
    #[test]
    fn a_migration_may_take_the_sum_of_its_steps_limits() {
        let plan = plan();
        assert_eq!(plan.groups[0].limit(0), Some(Limit::seconds(150)));
        // Boundary: past the group's migrations, none.
        assert_eq!(plan.groups[0].limit(4), None);
    }

    /// Verifies: REQ-MIGRATIONS-31. Technique: partition. Oracle: specification.
    #[test]
    fn the_lease_is_waited_for_within_its_limit_and_holds_the_rollout_past_it() {
        let wait = plan().lease_wait(Incarnation(2), Moment::from_seconds(100));
        assert_eq!(wait.waiting(), Waiting::Lease(Incarnation(2)));
        assert_eq!(wait.until(), Moment::from_seconds(130));
        assert_eq!(wait.consequence(), Consequence::Hold);
    }

    /// Verifies: REQ-MIGRATIONS-31. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_of_wait_is_bounded_by_the_plan_s_own_limit_for_it() {
        let plan = plan();
        let unit = Unit(1);
        let limits = [
            (Waiting::Lease(Incarnation(1)), Limit::seconds(30)),
            (Waiting::Repair(unit), Limit::minutes(20)),
            (Waiting::Isolation(unit), Limit::minutes(5)),
            (Waiting::Hop(unit), Limit::minutes(5)),
            (Waiting::Trial(unit), Limit::minutes(15)),
            (Waiting::Rejoin(unit), Limit::minutes(5)),
            (Waiting::Window(Group(0)), Limit::minutes(10)),
            (Waiting::Migration(Group(0), 1), Limit::seconds(150)),
        ];
        let since = Moment::from_seconds(40);
        for (waiting, limit) in limits {
            assert_eq!(plan.limit(waiting), Some(limit), "{waiting}");
            // The wait for it: its limit after its beginning, with the
            // consequence its kind declares.
            let wait = plan.wait(waiting, since);
            assert_eq!(wait.map(|wait| wait.until()), Some(since.after(limit)));
            assert_eq!(
                wait.map(|wait| wait.consequence()),
                Some(waiting.consequence())
            );
        }
        // A migration the plan does not declare, of a group it has or not.
        assert_eq!(plan.limit(Waiting::Migration(Group(1), 0)), None);
        assert_eq!(plan.limit(Waiting::Migration(Group(7), 0)), None);
        assert_eq!(plan.wait(Waiting::Migration(Group(1), 0), since), None);
        // An admission's end is its grant's, never a limit of the plan's.
        assert_eq!(plan.limit(Waiting::Admission(unit)), None);
        assert_eq!(plan.wait(Waiting::Admission(unit), since), None);
    }
}
