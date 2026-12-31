// SPDX-License-Identifier: Apache-2.0

//! What `atomos-init` says to `--version`, `--help` and a word it does not
//! know, run as a program of the started system: a test's process is never
//! the first of its PID namespace, so the program it starts is never PID 1
//! (`atomos_init::boot::as_a_program`), and boots nothing.

/// Verifies: REQ-ARG-15, REQ-ARG-17. Technique: partition -- `--version`,
/// `--help` and a word it does not know. Oracle: specification (its tree,
/// `atomos_init::command_line::COMMAND_LINE`: the help, the version line of
/// decision 0068, GNU's refusal with the usage status, each line an entry
/// of the journal at the information level, as everything else it says as
/// a program of the started system).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered_at(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-init")),
            &atomos_init::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Info)
        ),
        Vec::<String>::new()
    );
}
