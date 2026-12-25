// SPDX-License-Identifier: Apache-2.0

//! The planner every run plans by: the planner of roadmap M16.2 as the
//! contract names it ([`Composer`]), handed the simulation's limits. The
//! contract hands a planner one pass of a fleet to one generation, so what
//! a run judges is how the planner lays a pass -- each group's migrations
//! in their order, its finalisation, its budget, its digest; the paths,
//! cohorts, waves and orders across passes, which the contract's fleet
//! does not carry, are judged by the planner's own tests.

use atomos_migrate::planner::Composer;

use crate::scenario::LIMITS;

/// The planner, bounding every wait by the simulation's limits.
#[must_use]
pub fn planner() -> Composer {
    Composer { limits: LIMITS }
}

#[cfg(test)]
mod tests {
    use atomos_migrate::contract::{Planner, Unit};
    use atomos_migrate::planner::budget;
    use atomos_modulekit::migration::declaration::Phase;

    use super::planner;
    use crate::scenario::{LIMITS, Scenario};

    /// Verifies: REQ-MIGRATIONS-30, REQ-MIGRATIONS-34. Technique: property. Oracle: specification.
    #[test]
    fn the_plan_is_its_fleet_s_with_derived_budgets_and_expands_first() {
        for seed in 0..200 {
            let fleet = Scenario::generate(seed).fleet;
            let plan = planner().plan(&fleet);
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
        let plan = planner().plan(&fleet);
        let planned: Vec<Phase> = plan.group(name).map_or_else(Vec::new, |group| {
            group
                .migrations
                .iter()
                .map(|migration| migration.declaration().phase)
                .collect()
        });
        // Oracle: section 2.5 point 3 -- the expands first, then the
        // contracts, then the converts.
        let rank = |phase: &Phase| match phase {
            Phase::Expand => 0,
            Phase::Contract { .. } => 1,
            Phase::Convert => 2,
        };
        let mut expected = declared;
        expected.sort_by_key(rank);
        assert_eq!(planned, expected);
    }

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn the_same_fleet_is_fenced_by_the_same_digest_and_another_by_another() {
        let fleet = Scenario::generate(3).fleet;
        assert_eq!(
            planner().plan(&fleet).digest,
            planner().plan(&fleet.clone()).digest
        );
        let mut other = fleet.clone();
        other.units.push(Unit(99));
        assert_ne!(planner().plan(&fleet).digest, planner().plan(&other).digest);
    }
}
