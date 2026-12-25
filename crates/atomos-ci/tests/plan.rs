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

/// Verifies: REQ-CI-354, REQ-CI-351. Technique: partition (each tier on 8 cores with 16 GiB
/// and on 64 cores with 128 GiB). Oracle: approved (the plans' golden files).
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

/// The page that explains the CI.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/ci.md");

/// `page` with the block of its section "The stages" -- the first `text`
/// block after the heading -- holding `list`; none where it has no such
/// block.
fn with_list(page: &str, list: &str) -> Option<String> {
    let section = page.find("\n## The stages\n")?;
    let opened = section + page[section..].find("```text\n")? + "```text\n".len();
    let closed = opened + page[opened..].find("```")?;
    Some(format!("{}{list}{}", &page[..opened], &page[closed..]))
}

/// Verifies: REQ-CI-14. Technique: exhaustive (the page's whole block against
/// `cargo xtask ci --list`'s text). Oracle: approved (the page's block, the model's
/// stages and tiers; §8: every shown command output is the command's).
#[test]
fn the_page_shows_the_stages_as_the_driver_lists_them() {
    let page = std::fs::read_to_string(PAGE).expect("docs/ci.md read");
    let listed = plan::listed();
    let written =
        with_list(&page, &listed).expect("docs/ci.md has a text block under \"The stages\"");
    if std::env::var_os("ATOMOS_BLESS").is_some() {
        std::fs::write(PAGE, &written).expect("docs/ci.md written");
    }
    assert!(
        std::fs::read_to_string(PAGE).expect("docs/ci.md read") == written,
        "docs/ci.md does not show the stages as `cargo xtask ci --list` says them; write it with \
         ATOMOS_BLESS=1 cargo test -p atomos-ci --test plan"
    );
    assert!(listed.contains("  replay       feature release\n"));
    assert_eq!(with_list("## Another\n```text\nx```\n", "y"), None);
}
