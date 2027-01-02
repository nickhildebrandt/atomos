// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask layout`, `build layout`, `validate layout` and `build
//! branch` as a person types them: the task reaches the
//! repository's move, and a command line it does not take is refused with
//! the usage status and the pointer to the help; and the program held as
//! temporary code, to go by its day.

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The repository's list of temporary code, held by the lists' rule C-LISTS-1.
const TEMPORARY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/temporary-code.tsv");

/// Verifies: REQ-CI-597, REQ-ARG-2 (decision 0285). Technique: partition.
/// Oracle: specification. `layout` without a command, with one it does not
/// know, and the former word `restructure`, each end with the usage status
/// 3 and say what is wrong -- the task's own word reaches the move, not the
/// driver's list of stages -- and `layout --help` names its commands,
/// `build --help` and `validate --help` the move's beneath them.
#[test]
fn the_task_reaches_the_move_and_refuses_a_command_it_does_not_take() {
    for (words, said) in [
        (&["layout"][..], "cargo xtask: missing command"),
        (&["layout", "undo"], "cargo xtask: unknown command 'undo'"),
        (
            &["restructure", "plan"],
            "cargo xtask: unknown command 'restructure'",
        ),
        (
            &["layout", "regenerate"],
            "cargo xtask: unknown command 'regenerate'",
        ),
    ] {
        let output = Run::new(XTASK)
            .args(words)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{words:?}: {stderr}");
        assert!(stderr.contains(said), "{words:?}: {stderr}");
    }
    for (verb, commands) in [
        ("layout", &["show", "why"][..]),
        ("build", &["layout", "branch"]),
        ("validate", &["layout"]),
    ] {
        let output = Run::new(XTASK)
            .args([verb, "--help"])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{verb}: {stdout}");
        for command in commands {
            assert!(
                stdout.contains(&format!("\n  {command} ")),
                "{verb} {command}: {stdout}"
            );
        }
    }
}

/// Verifies: REQ-CI-597, REQ-CI-599, REQ-CI-624. Technique: partition of
/// the steps named (none, S, T, both). Oracle: specification. Every command
/// of the move that names no step ends with the usage status 3 and says the
/// steps there are; the comparison of two checkouts that names one or both
/// is taken, and fails as a comparison, with status 1, where the checkouts
/// are not there.
#[test]
fn every_command_of_the_move_is_refused_without_a_step_and_taken_with_one() {
    let between = [
        "validate",
        "layout",
        "--before",
        "/absent/a",
        "--after",
        "/absent/b",
    ];
    let run = |words: &[&str]| {
        let output = Run::new(XTASK)
            .args(words)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    for words in [
        &["layout", "show"][..],
        &["build", "layout", "--into", "/absent/c"],
        &between,
        &["layout", "why", "/absent/brief.md"],
        &["build", "branch", "--branch", "b", "--onto", "m"],
    ] {
        let (status, said) = run(words);
        assert_eq!(status, Some(3), "{words:?}: {said}");
        assert!(
            said.contains("--structure") && said.contains("--tests"),
            "{words:?}: {said}"
        );
    }
    for steps in [
        &["--structure"][..],
        &["--tests"],
        &["--structure", "--tests"],
    ] {
        let (status, said) = run(&[&between[..], steps].concat());
        assert_eq!(status, Some(1), "{steps:?}: {said}");
        assert!(said.contains("/absent/a"), "{steps:?}: {said}");
    }
}

/// Verifies: REQ-CI-600. Technique: exhaustive. Oracle: specification.
/// The move's program is temporary code: the repository's list of it names
/// the program's folder with its last day and the row whose work removes
/// it, which the lists' rule C-LISTS-1 holds.
#[test]
fn the_move_s_program_is_listed_as_temporary_code() {
    let list = std::fs::read_to_string(TEMPORARY)
        .unwrap_or_else(|error| panic!("{TEMPORARY}: {}", atomos_error::said(&error)));
    let ours: Vec<&str> = list
        .lines()
        .filter(|line| line.starts_with("crates/atomos-ci/src/restructure\t"))
        .collect();
    assert_eq!(ours.len(), 1, "{list}");
    assert!(
        ours[0].contains("\tuntil: 2027-01-16\trow: M3.251\t"),
        "{}",
        ours[0]
    );
}
