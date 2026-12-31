// SPDX-License-Identifier: Apache-2.0

//! What `atomos-trial-generator` says to `--version` and `--help`: what its
//! tree says, as every atomos program says it. A word it does not know is
//! refused where it says what it did, the kernel's log, which
//! `tests/program.rs` holds with every other refusal: not on standard error
//! alone, as `atomos_testkit_programs::command_line::unanswered` expects it.

use atomos_testkit::run::Run;

/// Verifies: REQ-ARG-15. Technique: partition -- `--version` and `--help`.
/// Oracle: specification (its tree,
/// `atomos_trial_generator::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, each on standard output with 0 and
/// nothing on standard error).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    let line = &atomos_trial_generator::command_line::COMMAND_LINE;
    for (word, answer) in [
        (
            "--version",
            format!("{}\n", atomos_version::Identity::of(line.root.name)),
        ),
        ("--help", atomos_arguments::help(line, &[line.root])),
    ] {
        let output = Run::new(env!("CARGO_BIN_EXE_atomos-trial-generator"))
            .args([word])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned()
            ),
            (Some(0), answer, String::new()),
            "{word}"
        );
    }
}
