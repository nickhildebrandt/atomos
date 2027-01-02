// SPDX-License-Identifier: Apache-2.0

//! The driver's command line, end to end: a command line it does not read
//! ends in three, pointing at the help of the command it named, a former
//! spelling refused as any unknown word; `stage list` says each stage and
//! its tiers; and a run's `-n` says its plan and starts nothing.

use std::path::PathBuf;

use crate::{Fixture, TOOLS};

#[test]
fn a_misused_command_line_ends_in_three() {
    let fixture = Fixture::new(TOOLS);
    for (arguments, pointer) in [
        (&["test", "lnt"][..], "cargo xtask test --help"),
        (&["test", "--fast"], "cargo xtask test --help"),
        (&["test", "format", "secrts"], "cargo xtask test --help"),
        (&["test", "--part"], "cargo xtask test --help"),
        (&[], "cargo xtask --help"),
        (&["deploy"], "cargo xtask --help"),
        (
            &["__conservation", "run", "lcov"],
            "cargo xtask __conservation --help",
        ),
        (&["__shares", "shares"], "cargo xtask __shares --help"),
        (
            &["evidence", "create", "output.log"],
            "cargo xtask evidence create --help",
        ),
        (&["setup", "--now"], "cargo xtask setup --help"),
        (&["__job"], "cargo xtask __job --help"),
        (&["base", "show", "develop"], "cargo xtask base show --help"),
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors.starts_with("cargo xtask: ")
                && said
                    .errors
                    .contains(&format!("Try '{pointer}' for more information.\n")),
            "{arguments:?}: {said:?}"
        );
    }
    // A job no run plans is refused by the job itself, in the same status.
    for arguments in [&["__job", "lint/legacy"][..], &["__job", "lint"]] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
    }
    // A former spelling is refused as any unknown word, nothing warned of
    // as former (decision 0082): the book's `status` and `tidy` took the
    // places of `doctor` and `format` (D-20261223-0343, D-20261231-1022).
    for former in [
        &["ci", "--tier", "commit"][..],
        &["judge"],
        &["withhold"],
        &["doctor"],
        &["format", "crates"],
    ] {
        let said = fixture.xtask(former, &[]);
        assert_eq!(said.code, Some(3), "{said:?}");
        assert!(
            said.errors
                .starts_with(&format!("cargo xtask: unknown command '{}'\n", former[0]))
                && !said.errors.contains("decision 0082"),
            "{said:?}"
        );
    }
    let said = fixture.xtask(&["--help"], &[]);
    assert_eq!(said.code, Some(0));
    assert!(
        said.output
            .contains("Exit status:\n   0  if what was asked was done and holds\n"),
        "{said:?}"
    );
}

#[test]
fn the_list_says_each_stage_and_its_tiers() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["stage", "list"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .starts_with("stages, in execution order, and the tiers that run them:\n")
    );
    assert!(
        said.output.contains("  contract     feature release\n"),
        "{}",
        said.output
    );
    assert!(
        said.output
            .contains("  fuzz         none: the router's VM runs it, by its name\n")
    );
}

#[test]
fn the_plan_is_said_and_nothing_started() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["test", "-n", "--strict"], &[("ATOMOS_CI_CORES", "8")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    // The memory is the machine's that runs the test: said, and left out
    // of the golden file, in the first line and in a job that takes the
    // whole machine. The planner's own tests hold the sizes on 8 and 64
    // cores (crates/atomos-ci/tests/plan.rs).
    let mut lines: Vec<String> = said.output.lines().map(str::to_owned).collect();
    let memory = lines[1]
        .strip_prefix("on 8 cores and ")
        .and_then(|rest| rest.split_once(" of memory, "))
        .filter(|(_, kept)| kept.ends_with(" kept for the machine"))
        .map(|(memory, _)| format!("8 cores, {memory},"));
    let Some(memory) = memory else {
        panic!("{}", lines[1]);
    };
    lines[1] = "on 8 cores and the machine's memory".to_owned();
    for line in &mut lines[2..] {
        *line = line.replace(&memory, "8 cores, the machine's memory,");
    }
    let said = lines.join("\n") + "\n";
    atomos_testkit::golden::held(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/plan/feature-strict.txt"),
        said,
    );
    assert!(
        !fixture.directory.path().join("target/ci").exists(),
        "nothing ran"
    );
    assert_eq!(fixture.kept(), []);
}
