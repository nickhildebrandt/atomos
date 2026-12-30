// SPDX-License-Identifier: Apache-2.0

//! What a job is handed of its caller: the run's inputs and the driver's
//! own variables and nothing else, no writer mode, and the list of gaps
//! written by the coverage stage named alone.

use crate::{Fixture, TOOLS};

/// Verifies: REQ-CI-601. Technique: partition (each writer mode, the empty
/// value at its boundary). Oracle: specification (CONTRIBUTING §5d rule 32:
/// a golden is blessed by a person's command, never by a gate).
/// A stage that would write what it judges under a caller's writer mode
/// still fails on a planted difference, and the golden stays as planted.
#[test]
fn a_writer_mode_of_the_caller_s_reaches_no_job_and_a_planted_difference_still_fails() {
    for (name, value) in [
        ("ATOMOS_BLESS", "1"),
        ("ATOMOS_BLESS", ""),
        ("ATOMOS_COVERAGE_GAPS", "write"),
    ] {
        let fixture = Fixture::new(TOOLS);
        fixture.write("ci/golden.txt", "kept\n");
        fixture.told(&[("JUDGES", "clippy")]);
        let said = fixture.xtask(&["ci", "clippy"], &[(name, value)]);
        assert_eq!(said.code, Some(1), "{name}={value:?}: {said:?}");
        let all = said.all();
        assert!(all.contains("FAIL  clippy: the golden differs"), "{all}");
        assert!(
            all.contains(&format!("{name}  handed to no job: ")),
            "{all}"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.root().join("ci/golden.txt")).expect("read"),
            "kept\n",
            "{name}={value:?}"
        );
    }
}

/// Verifies: REQ-CI-601. Technique: partition (an input, a writer mode,
/// another variable of the project's own). Oracle: specification (the
/// driver's list of inputs, `atomos_ci::inputs::INPUTS`).
/// A job's variables of the project's own are exactly the caller's inputs
/// and what the driver hands every job itself; the plan says each of the
/// caller's.
#[test]
fn a_job_is_handed_the_caller_s_inputs_and_the_driver_s_own_and_nothing_else() {
    let fixture = Fixture::new(TOOLS);
    fixture.told(&[("LISTS", "clippy")]);
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("ATOMOS_PROPTEST_CASES", "16"),
            ("ATOMOS_CACHE_SIZE", "80GB"),
            ("ATOMOS_BLESS", "1"),
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    // The advisories' copy is the driver's own too, handed where the
    // machine holds a current one (`atomos_ci::snapshot`, whose own tests
    // hold it): left out here, as a machine has it or not.
    let own: Vec<&str> = all
        .lines()
        .find_map(|line| line.strip_prefix("the job's own: "))
        .unwrap_or_else(|| panic!("the job's own variables said: {all}"))
        .split_whitespace()
        .filter(|name| *name != "ATOMOS_CI_ADVISORY_DB")
        .collect();
    assert_eq!(
        own,
        [
            "ATOMOS_CI_DIVISION",
            "ATOMOS_CI_DRIVER",
            "ATOMOS_CI_EXPORTED",
            "ATOMOS_CI_HISTORY",
            "ATOMOS_CI_JOBSERVER",
            "ATOMOS_CI_JOB_CORES",
            "ATOMOS_CI_KEPT",
            "ATOMOS_CI_LEFT_OUT",
            "ATOMOS_CI_LEFT_OUT_ROWS",
            "ATOMOS_CI_NOTE",
            "ATOMOS_CI_PART",
            "ATOMOS_CI_RECORDS",
            "ATOMOS_CI_RUN",
            "ATOMOS_CI_SKIPS",
            "ATOMOS_CI_STRICT",
            "ATOMOS_CI_TIER",
            "ATOMOS_CI_TREE",
            "ATOMOS_FIXTURE_DIRTY",
            "ATOMOS_FIXTURE_REVISION",
            "ATOMOS_PROPTEST_CASES",
            "ATOMOS_PROPTEST_KEPT"
        ],
        "{all}"
    );
    for line in [
        "ATOMOS_PROPTEST_CASES=16  how many cases each property test tries in a stage of \
         ci/legacy.sh (default: 256)",
        "set for a machine given more time, or less, for the property tests",
        "ATOMOS_BLESS  handed to no job: a test it reaches would write its golden and pass",
        "ATOMOS_CACHE_SIZE  handed to no job: no input of a run's",
    ] {
        assert!(all.contains(line), "{line}: {all}");
    }
}

/// Verifies: REQ-CI-601. Technique: state transition (the list of gaps
/// written by the one command that writes it, refused with anything a gate
/// runs). Oracle: specification (the brief's "a person's explicit command
/// outside the gate").
#[test]
fn the_list_of_gaps_is_written_by_the_coverage_stage_named_alone_and_by_no_gate() {
    let fixture = Fixture::new(TOOLS);
    fixture.write("ci/golden.txt", "kept\n");
    fixture.told(&[("JUDGES", "coverage")]);
    let plan = fixture.xtask(&["ci", "--plan", "coverage", "--write-gaps"], &[]);
    assert_eq!(plan.code, Some(0), "{plan:?}");
    assert!(
        plan.output
            .contains("ATOMOS_COVERAGE_GAPS=write bash ci/legacy.sh coverage"),
        "{plan:?}"
    );
    let said = fixture.xtask(&["ci", "coverage", "--write-gaps"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        std::fs::read_to_string(fixture.root().join("ci/golden.txt")).expect("read"),
        "made\n"
    );
    for refused in [
        &["ci", "--write-gaps", "--tier", "feature"][..],
        &["ci", "--write-gaps", "--tier", "feature", "coverage"],
        &["ci", "--write-gaps", "coverage", "deps"],
        &["ci", "--write-gaps"],
        &["ci", "commit", "message", "--write-gaps"],
    ] {
        let said = fixture.xtask(refused, &[]);
        assert_eq!(said.code, Some(3), "{refused:?}: {said:?}");
        assert!(
            said.errors.contains(
                "--write-gaps writes the list of gaps from the coverage stage named alone"
            ),
            "{said:?}"
        );
    }
}
