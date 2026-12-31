// SPDX-License-Identifier: Apache-2.0

//! What `atomos-ingress` says to `--version`, `--help` and a word it does
//! not know: what its tree says, as every atomos program says it.

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help` and a
/// word it does not know. Oracle: specification (its tree,
/// `atomos_ingress::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal said in the journal at error, with the
/// usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered_at(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-ingress")),
            &atomos_ingress::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error),
        ),
        Vec::<String>::new()
    );
}
