// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask restructure` as a person types it: the task reaches the
//! repository's move, and a command line it does not take is refused with
//! the usage status and what it takes; and the program held as temporary
//! code, to go by its day.

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The repository's list of temporary code (`check_temporary_exceptions`).
const TEMPORARY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/temporary-code.tsv");

/// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
/// `restructure` without a command, and with one it does not know, ends
/// with the usage status 3 and names the commands it takes -- the task's
/// own word reaches the move, not the driver's list of stages.
#[test]
fn the_task_reaches_the_move_and_refuses_a_command_it_does_not_take() {
    for (words, said) in [
        (
            &["restructure"][..],
            "restructure takes plan, apply, compare or paths, not \"\"",
        ),
        (
            &["restructure", "undo"],
            "restructure takes plan, apply, compare or paths, not \"undo\"",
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
}

/// Verifies: REQ-CI-600. Technique: inspection. Oracle: specification.
/// The move's program is temporary code: the repository's list of it names
/// the program's folder with its last day and the row whose work removes
/// it, which the contract stage's `check_temporary_exceptions` holds.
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
