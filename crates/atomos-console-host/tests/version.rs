// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-console-host` says to its arguments: to `--version`,
//! `--help` and a word it does not know what its tree says -- before it
//! reads its environment.

use std::path::Path;

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_console_host::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered(
            Path::new(env!("CARGO_BIN_EXE_atomos-console-host")),
            &atomos_console_host::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}
