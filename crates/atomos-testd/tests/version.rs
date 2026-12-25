// SPDX-License-Identifier: Apache-2.0

//! What `atomos-testd` says to `--version`, `--help` and a word it does not
//! know: what its tree says, before it does anything else; and to a word it
//! is given without what the word needs, how the word is used.

use atomos_testkit::run::Run;

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_testd::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-testd")),
            &atomos_testd::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique: error guessing -- the
/// breaker of the USB admission service's unit asked without the disk it tries. Oracle: the
/// daemon's word: it fails, names the word and says how it is used, before it tries anything.
#[test]
fn the_admission_breaker_asked_without_a_disk_says_how_it_is_asked() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["admission"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "admission: admission <a disk's device node>\n"
    );
}
