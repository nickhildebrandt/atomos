// SPDX-License-Identifier: Apache-2.0

//! The one loader of the enforced `AppArmor` profiles: a step of the
//! hardening module's own, wherever a unit's profile is enforced.

use atomos_config::expectations;
use atomos_engine::plan::{self, Auxiliary};

use super::common;
use super::consumer;

/// Verifies: STD-SEC-77, M4.9 (the coordinator's ruling of 2026-12-30 on
/// simpler-r31 E2). Technique: partition -- a machine with a pool, whose
/// ARC's unit is enforced beside the status agent's and the authority's,
/// and one without, whose status agent and authority alone are (decisions
/// 0302 and 0297 point 4) -- and every machine of every example project.
/// Oracle: the claims' own list (`expectations::enforced_on`).
///
/// Where a unit is enforced -- on every machine, the status agent's and the
/// authority's -- the module plans a step of its own that lays the one
/// loader of the enforced profiles, naming exactly the profiles the claims
/// ask enforced there.
#[test]
fn the_one_loader_is_a_step_of_its_own_where_a_profile_is_enforced() {
    for example in common::every_example_machine() {
        let (config, _) = common::assembled_as_built(&example);
        let plan = common::plan_of(&example);
        let named: Vec<&str> = plan::steps_of(&plan, atomos_modules::hardening::ID)
            .iter()
            .filter_map(|planned| planned.step.inputs.get("enforced"))
            .map(String::as_str)
            .collect();
        let profiles: Vec<String> = expectations::enforced_on(&config)
            .iter()
            .map(|unit| unit.trim_end_matches(".service").to_owned())
            .collect();
        // Never none: the status agent and the authority every machine runs
        // are enforced.
        assert_eq!(named, [profiles.join(" ").as_str()], "{example}");
    }
    // Neither sleeps: the way to sleep is held under a profile (decision 0400).
    let pooled = common::alone(
        "sleep: never\npools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: \
         srv\n        path: /srv\n",
    );
    let registry = atomos_modules::registry().expect("it registers");
    // Every machine loads one: the status agent and the authority it runs
    // are enforced (decisions 0302 and 0297); a pool's sizing and its host
    // ID's writer join them, and the pool's five units of its upkeep after
    // them.
    for (config, enforced) in [
        (
            &pooled,
            &[
                "atomos-authority",
                "atomos-node-status",
                "atomos-zfs-arc",
                "atomos-zfs-hostid",
                "atomos-pool-reserve-data",
                "atomos-scrub-data",
                "atomos-trim-data",
                "atomos-device-errors-data",
                "atomos-pool-room-data",
            ][..],
        ),
        (&consumer(), &["atomos-authority", "atomos-node-status"][..]),
    ] {
        let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
        let steps = plan::steps_of(&plan, atomos_modules::hardening::ID);
        let loading: Vec<_> = steps
            .iter()
            .filter(|planned| planned.step.inputs.contains_key("enforced"))
            .collect();
        assert_eq!(loading.len(), 1, "{} steps", steps.len());
        for planned in loading {
            assert_eq!(
                planned.step.summary,
                "Load the enforced AppArmor profiles at each start"
            );
            let profiles: Vec<String> = expectations::enforced_on(config)
                .iter()
                .map(|unit| unit.trim_end_matches(".service").to_owned())
                .collect();
            assert_eq!(
                planned.step.inputs.get("enforced"),
                Some(&profiles.join(" "))
            );
            assert_eq!(profiles, enforced);
        }
    }
}
