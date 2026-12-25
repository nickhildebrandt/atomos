// SPDX-License-Identifier: Apache-2.0

//! The plan a run is started by, as `cargo xtask ci --plan` says it, on two
//! machines: a laptop of 8 cores and 16 GiB, and a build VM of 64 cores and
//! 128 GiB. The same stages and jobs, in the same order, each sized to the
//! machine it runs on; nothing assumes either (decision 0200).
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-ci --test plan` writes the golden
//! files under `tests/golden/plan/` again.

use std::path::PathBuf;

use atomos_ci::inputs::{self, Inputs};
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

/// The golden file `name` of a plan said.
fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/plan")
        .join(name)
}

/// Verifies: REQ-CI-354, REQ-CI-351. Technique: partition (each tier on 8 cores with 16 GiB
/// and on 64 cores with 128 GiB). Oracle: approved (the plans' golden files).
#[test]
fn each_tier_is_planned_to_the_machine_it_runs_on() {
    for tier in [Tier::Commit, Tier::Feature, Tier::Release] {
        let asked = Asked {
            tier: Some(tier),
            ..Asked::default()
        };
        let laptop = plan::plan(&asked, &machine(8, 16), Inputs::default());
        let server = plan::plan(&asked, &machine(64, 128), Inputs::default());
        atomos_testkit::golden::held(
            golden(&format!("{}-8-cores-16-gib.txt", tier.word())),
            laptop.said(),
        );
        atomos_testkit::golden::held(
            golden(&format!("{}-64-cores-128-gib.txt", tier.word())),
            server.said(),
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

/// The page that explains the CI.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/ci.md");

/// `page` with the block of its section "The stages" -- the first `text`
/// block after the heading -- holding `list`; none where it has no such
/// block.
fn with_list(page: &str, heading: &str, list: &str) -> Option<String> {
    let section = page.find(&format!("\n## {heading}\n"))?;
    let opened = section + page[section..].find("```text\n")? + "```text\n".len();
    let closed = opened + page[opened..].find("```")?;
    Some(format!("{}{list}{}", &page[..opened], &page[closed..]))
}

/// Verifies: REQ-CI-14, REQ-CI-601. Technique: exhaustive (the page's blocks
/// against `cargo xtask ci --list`'s text and the driver's list of inputs).
/// Oracle: approved (the page's blocks, the model's stages and tiers, and
/// `atomos_ci::inputs`; §8: every shown command output is the command's).
#[test]
fn the_page_shows_the_stages_and_the_caller_s_variables_as_the_driver_lists_them() {
    let page = std::fs::read_to_string(PAGE).expect("docs/ci.md read");
    let listed = plan::listed();
    let written = with_list(&page, "The stages", &listed)
        .and_then(|page| with_list(&page, "The caller's variables", &inputs::listed()))
        .expect("docs/ci.md has a text block under \"The stages\" and \"The caller's variables\"");
    atomos_testkit::golden::held(PAGE, written);
    assert!(listed.contains("  replay       feature release\n"));
    assert_eq!(
        with_list("## Another\n```text\nx```\n", "The stages", "y"),
        None
    );
}
