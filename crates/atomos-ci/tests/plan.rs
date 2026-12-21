// SPDX-License-Identifier: Apache-2.0

//! The plan a run is started by, as `cargo xtask ci --plan` says it, on two
//! machines: a laptop of 8 cores and 16 GiB, and a build VM of 64 cores and
//! 128 GiB. The same stages and jobs, in the same order, each sized to the
//! machine it runs on; nothing assumes either (decision 0200).
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-ci --test plan` writes the golden
//! files under `tests/golden/plan/` again.

use std::path::PathBuf;

use atomos_ci::machine::Machine;
use atomos_ci::model::Tier;
use atomos_ci::plan::{self, Asked, GIB};

/// A machine of `cores` and `gibibytes`.
fn machine(cores: usize, gibibytes: u64) -> Machine {
    Machine {
        cores,
        memory: gibibytes * GIB,
        key: "builder".to_owned(),
    }
}

/// `said` held to the golden file `name`, or written there when blessed.
fn golden(name: &str, said: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/plan")
        .join(name);
    if std::env::var_os("ATOMOS_BLESS").is_some() {
        std::fs::write(&path, said).expect("the golden file written");
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        kept == said,
        "{} is not what the plan says; if the change is meant, write it with ATOMOS_BLESS=1:\n{said}",
        path.display()
    );
}

#[test]
fn each_tier_is_planned_to_the_machine_it_runs_on() {
    for tier in [Tier::Commit, Tier::Feature, Tier::Release] {
        let asked = Asked {
            tier: Some(tier),
            ..Asked::default()
        };
        let laptop = plan::plan(&asked, &machine(8, 16));
        let server = plan::plan(&asked, &machine(64, 128));
        golden(
            &format!("{}-8-cores-16-gib.txt", tier.word()),
            &laptop.said(),
        );
        golden(
            &format!("{}-64-cores-128-gib.txt", tier.word()),
            &server.said(),
        );
        // The same jobs, in the same order; only their sizes follow the
        // machine.
        let ids = |plan: &plan::Plan| plan.jobs.iter().map(plan::Job::id).collect::<Vec<_>>();
        assert_eq!(ids(&laptop), ids(&server));
        for (small, large) in laptop.jobs.iter().zip(&server.jobs) {
            assert!(small.need.cores <= large.need.cores && small.need.memory <= large.need.memory);
            assert!(small.need.cores <= 8 && large.need.cores <= 64);
        }
    }
}
