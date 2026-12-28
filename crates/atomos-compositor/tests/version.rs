// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-compositor` says to `--version`, `--help` and a word it
//! does not know: what its tree says, before it does anything else.

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help` and a
/// word it does not know. Oracle: specification (its tree,
/// `atomos_compositor::command_line::COMMAND_LINE`: the help, the version
/// line of decision 0068, GNU's refusal said in the journal at error, with
/// the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-compositor")),
            &atomos_compositor::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error),
        ),
        Vec::<String>::new()
    );
}
