// SPDX-License-Identifier: Apache-2.0

//! The jobs of the driver's own that took the shell script's stages in
//! slice CI-6's piece 6b, end to end: the tests job, one build and every
//! program of it run, each an event of the run; and a run's take-over of
//! what an earlier run of the same tree passed (decision 0275 F4 (a)).

use crate::common::Said;
use crate::{Fixture, TOOLS, newest_run_events};

/// Verifies: REQ-CI-6156, REQ-CI-6158. Technique: scenario -- the
/// fixture's workspace, one crate's unit test passing, then failing.
/// Oracle: the verdicts of the stage of the shell script it replaces --
/// the L1-L2 step passed with the tests it counted, then failed, the job
/// and the run with it -- and REQ-CI-6158: each run's events hold the
/// program of the crate with its test, its crate and its outcome.
#[test]
fn the_tests_job_builds_once_runs_each_program_and_says_it_as_an_event() {
    let fixture = Fixture::new(TOOLS);
    let library = "crates/atomos-alpha/src/lib.rs";
    let tested = |sum: &str| {
        format!(
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The library.\n\n\
             #![forbid(unsafe_code)]\n\n#[cfg(test)]\nmod tests {{\n    #[test]\n    \
             fn adds() {{\n        assert_eq!(1 + 1, {sum});\n    }}\n}}\n"
        )
    };
    fixture.write(library, &tested("2"));
    fixture.write(
        "ci/machine-bound.tsv",
        "# No test bound to the machine.\n# kind: data\n# columns:\tcrate\ttarget\ttest\twhy\n",
    );
    fixture.git(&["add", "."]);
    // The fixture's build, never instrumented by a coverage run the test
    // may be part of, at the processor's level its configuration names:
    // cargo takes flags from the environment alone where it names any, and
    // the fixture's `atomos-hardware` refuses a build below the level.
    let environment = [
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
        ("RUSTFLAGS", ""),
        ("CARGO_ENCODED_RUSTFLAGS", "-C\u{1f}target-cpu=x86-64-v3"),
    ];
    let said = fixture.xtask(&["ci", "affected"], &environment);
    let all = said.all();
    assert_eq!(said.code, Some(0), "{all}");
    assert!(all.contains("L1-L2 tests passed (1 tests in "), "{all}");
    assert!(all.contains("built and recorded"), "one build: {all}");
    let program = |events: &[atomos_json::Value]| {
        events
            .iter()
            .find(|event| event["event"] == "program" && event["crate"] == "atomos-alpha")
            .cloned()
            .unwrap_or_else(|| panic!("the library's program among {events:?}"))
    };
    let passed = program(&newest_run_events(&fixture));
    assert_eq!(
        (
            &passed["job"],
            &passed["tests"],
            &passed["outcome"],
            &passed["target"]
        ),
        (
            &atomos_json::json!("affected/tests"),
            &atomos_json::json!(1),
            &atomos_json::json!("ok"),
            &atomos_json::json!("lib/atomos_alpha")
        )
    );
    fixture.write(library, &tested("3"));
    fixture.git(&["add", "."]);
    let said = fixture.xtask(&["ci", "affected"], &environment);
    let all = said.all();
    assert_eq!(said.code, Some(1), "{all}");
    assert!(all.contains("L1-L2 tests failed"), "{all}");
    let failed = program(&newest_run_events(&fixture));
    assert_eq!(failed["outcome"], "failed", "{failed}");
}

/// Verifies: REQ-CI-6159. Technique: state transition over the runs of
/// the clippy stage: one, its repeat asked to take over on the same tree,
/// a landing's gate asked to (the release tier, the effect stage), a run
/// not asked (a landing's), and a repeat asked after a changed byte.
/// Oracle: decision 0275 F4 (a) as the coordinator ruled it: the repeat
/// takes the job over, says from which run and runs nothing of it; a
/// landing's gate is refused the flag as a usage error; a run not asked
/// takes nothing over; a changed byte runs every job.
#[test]
fn a_repeat_on_the_same_tree_takes_over_what_passed_and_a_landing_takes_nothing() {
    let fixture = Fixture::new(TOOLS);
    let first = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(first.code, Some(0), "{first:?}");
    let print = std::fs::read_dir(fixture.directory.path().join("target/ci"))
        .expect("the runs")
        .map(|entry| entry.expect("a run").path().join("fingerprint.txt"))
        .find(|path| path.is_file())
        .expect("the run's fingerprint");
    let text = std::fs::read_to_string(print).expect("read");
    assert!(
        text.starts_with("tree ") && text.contains("\ntier commit\n"),
        "{text}"
    );
    let taken = |said: &Said| {
        said.all()
            .contains("clippy/legacy: taken over from the run ")
    };
    let repeat = fixture.xtask(&["ci", "--take-over", "clippy"], &[]);
    assert_eq!(repeat.code, Some(0), "{repeat:?}");
    assert!(taken(&repeat), "{repeat:?}");
    assert!(
        newest_run_events(&fixture)
            .iter()
            .any(|event| event["event"] == "taken over" && event["job"] == "clippy/legacy"),
        "the take-over in the events"
    );
    // A landing's gate is refused the flag, and runs whole without it.
    for gate in [
        &["ci", "--take-over", "--tier", "release"][..],
        &["ci", "--take-over", "effect"],
    ] {
        let refused = fixture.xtask(gate, &[]);
        assert_eq!(refused.code, Some(3), "{refused:?}");
        assert!(
            refused
                .all()
                .contains("--take-over takes nothing over in a landing's gate"),
            "{refused:?}"
        );
    }
    let landing = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(landing.code, Some(0), "{landing:?}");
    assert!(!taken(&landing), "{landing:?}");
    fixture.write("crates/atomos-alpha/src/data.txt", "a changed byte\n");
    fixture.git(&["add", "."]);
    let changed = fixture.xtask(&["ci", "--take-over", "clippy"], &[]);
    assert_eq!(changed.code, Some(0), "{changed:?}");
    assert!(!taken(&changed), "{changed:?}");
}
