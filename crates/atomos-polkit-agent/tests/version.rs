// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-polkit-agent` says to `--version`, `--help` and a word it
//! does not know: what its tree says, before it does anything else -- no
//! session, no display and no bus asked.

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_polkit_agent::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-polkit-agent")),
            &atomos_polkit_agent::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}
