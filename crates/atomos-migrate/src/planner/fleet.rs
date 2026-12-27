// SPDX-License-Identifier: Apache-2.0

//! The planner as the contract of a rollout names it
//! ([`Planner`]; roadmap M16.12): handed a
//! [`Fleet`] -- one pass of its groups to one target generation, the
//! migrations of each already chosen -- it lays that pass as
//! [`compose`](crate::planner::compose) lays each pass of a plan, and
//! answers with the part a reconciler carries out.

use std::collections::BTreeMap;

use atomos_modulekit::migration::names::Name;

use crate::contract::{Fleet, FleetGroup, GroupPlan, Limits, Plan, Planner, Unit};
use crate::planner::budget;
use crate::planner::plan::{Act, GroupPass, Instance, Layout, Stage, Subject, crossed};
use crate::planner::{Observed, Target};

/// The planner, for the contract of a rollout: every unit takes the
/// fleet's target in one pass, each group's expands before its first
/// member, its contracts and converts after its finalisation, its budget
/// derived from its redundancy ([`budget::of`]).
#[derive(Debug, Clone, Copy)]
pub struct Composer {
    /// What every wait of a plan is bounded by: the device's and the
    /// cluster's own (decision 0051), as the host hands them.
    pub limits: Limits,
}

impl Planner for Composer {
    fn plan(&mut self, fleet: &Fleet) -> Plan {
        let observed = Observed::default();
        let target = Target::default();
        let mut layout = Layout::new(&observed, &target, &[]);
        let stage = Stage::Pass {
            cohort: fleet.units.iter().min().copied().unwrap_or(Unit(0)),
            pass: 0,
        };
        let hops: BTreeMap<Unit, Instance> = fleet
            .units
            .iter()
            .map(|&unit| {
                (
                    unit,
                    Instance {
                        stage: stage.clone(),
                        subject: Subject::Unit(unit),
                        act: Act::Hop {
                            version: fleet.target.to_string(),
                        },
                        impact: None,
                        irreversible: false,
                    },
                )
            })
            .collect();
        let mut groups: Vec<&FleetGroup> = fleet.groups.iter().collect();
        groups.sort_by_key(|group| group.group);
        let mut plans = Vec::with_capacity(groups.len());
        for group in groups {
            let from = group
                .migrations
                .iter()
                .map(|migration| migration.declaration().from)
                .min()
                .unwrap_or(fleet.target);
            let ordered = crossed(&group.migrations, from, fleet.target);
            let component: Option<Name> = group
                .migrations
                .first()
                .map(atomos_modulekit::migration::declaration::Migration::component);
            layout.group_pass(&GroupPass {
                stage: stage.clone(),
                group: group.group,
                kind: group.kind,
                primary: None,
                hops: &hops,
                members: &group.members,
                migrations: ordered.clone(),
                exclusive: false,
                finalise: component.map(|component| (component, fleet.target)),
            });
            let migrations = ordered
                .iter()
                .filter_map(|(name, ..)| {
                    group.migrations.iter().find(|migration| {
                        let declared = migration.declaration();
                        (
                            migration.component(),
                            declared.from,
                            declared.to,
                            declared.name,
                        ) == (name.component, name.from, name.to, name.name)
                    })
                })
                .cloned()
                .collect();
            let budget = budget::of(group);
            layout.group(group.group, &group.members, Some(budget), false);
            plans.push(GroupPlan {
                group: group.group,
                members: group.members.clone(),
                budget,
                migrations,
            });
        }
        for hop in hops.values() {
            layout.place(hop);
        }
        Plan {
            digest: layout.assemble().digest(),
            target: fleet.target,
            units: fleet.units.clone(),
            groups: plans,
            limits: self.limits,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::migration::declaration::{
        Basis, CostModel, Declaration, FailurePolicy, GroupKind, Impact, Migration, MigrationStep,
        Operation, Phase, Reversibility, Scope, Shape, Trigger,
    };
    use atomos_modulekit::migration::names::{Generation, Identifier, Name};

    use super::Composer;
    use crate::contract::{Fleet, FleetGroup, Group, Limits, Planner, Unit};
    use crate::planner::budget;

    /// The limits a host hands the planner.
    const LIMITS: Limits = Limits {
        lease: Limit::seconds(30),
        admission: Limit::minutes(30),
        repair: Limit::minutes(20),
        isolation: Limit::minutes(5),
        hop: Limit::minutes(5),
        trial: Limit::minutes(15),
        rejoin: Limit::minutes(5),
        window: Limit::minutes(10),
        observation: Limit::seconds(20),
    };

    /// A migration of `store` from 1 to 2 named `name`, in `phase`.
    fn migration(name: &'static str, phase: Phase) -> Migration {
        let (reversibility, operation, on_failure) = match phase {
            Phase::Expand => (
                Reversibility::Compatible,
                Operation::ImageHop,
                FailurePolicy::Revert,
            ),
            _ => (
                Reversibility::Irreversible,
                Operation::SqlApply {
                    table: Identifier::new("store_migrations"),
                },
                FailurePolicy::Hold,
            ),
        };
        let declaration = Declaration {
            from: Generation::of(&[1]),
            to: Generation::of(&[2]),
            name: Name::new(name),
            trigger: Trigger::Version,
            scope: Scope::Unit,
            shape: Shape::Collective { exclusive: false },
            phase,
            reversibility,
            preconditions: Vec::new(),
            steps: vec![MigrationStep {
                operation,
                limit: Limit::minutes(2),
            }],
            verification: Vec::new(),
            impact: Impact::Pause(CostModel::new(1, 2, Basis::Modelled)),
            on_failure,
        };
        Migration::declare(Name::new("store"), declaration).expect("the module kit admits it")
    }

    /// A fleet of three units: two replicas declaring a contract before
    /// an expand, and a router pair declaring nothing.
    fn fleet() -> Fleet {
        Fleet {
            target: Generation::of(&[2]),
            units: vec![Unit(0), Unit(1), Unit(2)],
            groups: vec![
                FleetGroup {
                    group: Group(1),
                    kind: GroupKind::RouterPair,
                    members: vec![Unit(1), Unit(2)],
                    needed: 1,
                    migrations: Vec::new(),
                },
                FleetGroup {
                    group: Group(0),
                    kind: GroupKind::Replicas,
                    members: vec![Unit(0), Unit(1)],
                    needed: 1,
                    migrations: vec![
                        migration("narrow", Phase::Contract { completes: None }),
                        migration("widen", Phase::Expand),
                    ],
                },
            ],
        }
    }

    /// Verifies: REQ-MIGRATIONS-29, REQ-MIGRATIONS-30, REQ-MIGRATIONS-60. Technique: partition. Oracle: specification.
    #[test]
    fn a_fleet_is_planned_in_one_pass_its_groups_in_order_and_their_expands_first() {
        let fleet = fleet();
        let plan = Composer { limits: LIMITS }.plan(&fleet);
        assert_eq!(plan.target, Generation::of(&[2]));
        assert_eq!(plan.units, fleet.units);
        assert_eq!(plan.limits, LIMITS);
        // The groups in their order, each with its members and the budget
        // its redundancy gives.
        assert_eq!(
            plan.groups
                .iter()
                .map(|group| (group.group, group.members.clone(), group.budget))
                .collect::<Vec<_>>(),
            [
                (
                    Group(0),
                    vec![Unit(0), Unit(1)],
                    budget::of(&fleet.groups[1])
                ),
                (
                    Group(1),
                    vec![Unit(1), Unit(2)],
                    budget::of(&fleet.groups[0])
                ),
            ]
        );
        // §2.5 point 3: the expand before the contract, whatever the order
        // declared.
        assert_eq!(
            plan.groups[0]
                .migrations
                .iter()
                .map(|migration| migration.declaration().name)
                .collect::<Vec<_>>(),
            [Name::new("widen"), Name::new("narrow")]
        );
        assert_eq!(plan.groups[1].migrations, Vec::new());
    }

    /// Verifies: REQ-MIGRATIONS-56. Technique: partition. Oracle: relation.
    #[test]
    fn the_same_fleet_is_fenced_by_the_same_digest_and_another_by_another() {
        let mut planner = Composer { limits: LIMITS };
        let fleet = fleet();
        assert_eq!(
            planner.plan(&fleet).digest,
            planner.plan(&fleet.clone()).digest
        );
        let mut reordered = fleet.clone();
        reordered.groups.reverse();
        assert_eq!(planner.plan(&fleet).digest, planner.plan(&reordered).digest);
        let mut other = fleet.clone();
        other.units.push(Unit(9));
        assert_ne!(planner.plan(&fleet).digest, planner.plan(&other).digest);
        // A group that lays nothing still fences: its members, and the
        // budget its redundancy gives them.
        let quiet = fleet
            .groups
            .iter()
            .position(|group| group.migrations.is_empty())
            .expect("a group without migrations");
        let mut regrouped = fleet.clone();
        regrouped.groups[quiet].members.pop();
        assert_ne!(planner.plan(&fleet).digest, planner.plan(&regrouped).digest);
        let mut empty = fleet;
        empty.units.clear();
        empty.groups.clear();
        assert_eq!(planner.plan(&empty).groups, Vec::new());
    }
}
