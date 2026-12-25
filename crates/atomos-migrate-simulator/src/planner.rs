// SPDX-License-Identifier: Apache-2.0

//! The reference planner: the smallest composition of a plan that keeps
//! the contract -- each group's budget derived from its redundancy, its
//! expands before its roll and its contracts and converts after its
//! finalisation, the simulation's limits -- which every run uses until
//! the planner (roadmap M16.2) runs in its place.

use atomos_migrate::contract::{Fleet, GroupPlan, Plan, PlanDigest, Planner};
use atomos_modulekit::migration::declaration::Phase;

use crate::budget;
use crate::entropy::Entropy;
use crate::scenario::LIMITS;

/// The reference planner.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReferencePlanner;

impl Planner for ReferencePlanner {
    fn plan(&mut self, fleet: &Fleet) -> Plan {
        let groups = fleet
            .groups
            .iter()
            .map(|group| {
                // The expands first, each kind in its declared order (§2.5,
                // point 3).
                let mut migrations = group.migrations.clone();
                migrations.sort_by_key(|migration| migration.declaration().phase != Phase::Expand);
                GroupPlan {
                    group: group.group,
                    members: group.members.clone(),
                    budget: budget::of(group),
                    migrations,
                }
            })
            .collect();
        Plan {
            digest: digest(fleet),
            target: fleet.target,
            units: fleet.units.clone(),
            groups,
            limits: LIMITS,
        }
    }
}

/// A stand-in for the plan's digest, which M9.16 takes: the fleet's
/// units, groups, members and migrations folded through the simulation's
/// generator -- the same for the same fleet, another for another, which is
/// all a fence needs to tell two plans apart. It fences; it signs nothing.
fn digest(fleet: &Fleet) -> PlanDigest {
    let mut state = 0;
    let mut fold = |value: u64| state = Entropy::new(state ^ value).next_u64();
    for unit in &fleet.units {
        fold(u64::from(unit.0));
    }
    for group in &fleet.groups {
        fold(u64::from(group.group.0));
        fold(u64::from(group.needed));
        group
            .members
            .iter()
            .for_each(|unit| fold(u64::from(unit.0)));
        fold(u64::try_from(group.migrations.len()).unwrap_or(u64::MAX));
    }
    let mut entropy = Entropy::new(state);
    let mut digest = [0u8; 32];
    for word in digest.as_chunks_mut::<8>().0 {
        *word = entropy.next_u64().to_be_bytes();
    }
    PlanDigest(digest)
}

#[cfg(test)]
mod tests {
    use atomos_migrate::contract::{Planner, Unit};
    use atomos_modulekit::migration::declaration::Phase;

    use super::ReferencePlanner;
    use crate::budget;
    use crate::scenario::{LIMITS, Scenario};

    /// Verifies: REQ-MIGRATIONS-30, REQ-MIGRATIONS-34. Technique: property. Oracle: specification.
    #[test]
    fn the_reference_plan_is_its_fleet_s_with_derived_budgets_and_expands_first() {
        for seed in 0..200 {
            let fleet = Scenario::generate(seed).fleet;
            let plan = ReferencePlanner.plan(&fleet);
            assert_eq!(plan.target, fleet.target, "seed {seed}");
            assert_eq!(plan.units, fleet.units, "seed {seed}");
            assert_eq!(plan.limits, LIMITS, "seed {seed}");
            assert_eq!(plan.groups.len(), fleet.groups.len(), "seed {seed}");
            for (shape, group) in fleet.groups.iter().zip(&plan.groups) {
                assert_eq!(group.group, shape.group, "seed {seed}");
                assert_eq!(group.members, shape.members, "seed {seed}");
                assert_eq!(group.budget, budget::of(shape), "seed {seed}");
                assert_eq!(
                    group.migrations.len(),
                    shape.migrations.len(),
                    "seed {seed}"
                );
                let expands: Vec<bool> = group
                    .migrations
                    .iter()
                    .map(|migration| migration.declaration().phase == Phase::Expand)
                    .collect();
                assert!(
                    expands.windows(2).all(|pair| pair[0] >= pair[1]),
                    "seed {seed}"
                );
            }
        }
    }

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_contract_declared_first_is_planned_after_the_expands() {
        let mut fleet = Scenario::generate(1).fleet;
        let Some(group) = fleet
            .groups
            .iter_mut()
            .find(|group| group.migrations.len() >= 2)
        else {
            panic!("a group of seed 1 declares two migrations");
        };
        group.migrations.reverse();
        let declared: Vec<Phase> = group
            .migrations
            .iter()
            .map(|migration| migration.declaration().phase)
            .collect();
        let name = group.group;
        let plan = ReferencePlanner.plan(&fleet);
        let planned: Vec<Phase> = plan.group(name).map_or_else(Vec::new, |group| {
            group
                .migrations
                .iter()
                .map(|migration| migration.declaration().phase)
                .collect()
        });
        let mut expected = declared;
        expected.sort_by_key(|phase| *phase != Phase::Expand);
        assert_eq!(planned, expected);
    }

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn the_same_fleet_is_fenced_by_the_same_digest_and_another_by_another() {
        let fleet = Scenario::generate(3).fleet;
        assert_eq!(
            ReferencePlanner.plan(&fleet).digest,
            ReferencePlanner.plan(&fleet.clone()).digest
        );
        let mut other = fleet.clone();
        other.units.push(Unit(99));
        assert_ne!(
            ReferencePlanner.plan(&fleet).digest,
            ReferencePlanner.plan(&other).digest
        );
    }
}
