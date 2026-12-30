// SPDX-License-Identifier: Apache-2.0

//! The `atomos` command lines a page or a help text shows, held to the
//! grammar the program parses with (CLI-071 of docs/cli/standard.md): the
//! README's commands (`tests/readme.rs`), a new project's `AGENTS.md`'s
//! (`tests/init.rs`) and the documentation's, the manual's and the help's
//! (`tests/documented.rs`).
//!
//! What is read, and how -- a line's words as a POSIX shell reads them, the
//! program found past a prompt, assignments, `sudo` and `env`, a page's
//! blocks and prose -- is the one reader of every program's documented
//! command lines, `atomos_conformance::command_line::shown`, handed
//! [`ATOMOS`]. What is atomos's alone is here: its program's name, and the
//! grammar a command is held to, clap's.

use atomos_conformance::command_line::shown::Shown;
use clap::error::ErrorKind;

/// The atomos program, as a command line names it: `atomos`, or a path
/// ending in `/atomos`.
pub(crate) const ATOMOS: &[&str] = &["atomos"];

/// Why the command line refuses a command shown, or nothing where it takes
/// it: `--help` and `--version` answer, and a sentence's name of a command
/// may leave out what the command requires and the value of the option it
/// ends with.
pub(crate) fn refused(command: &Shown) -> Option<String> {
    let Err(error) = atomos_cli::command_line::command().try_get_matches_from(&command.words)
    else {
        return None;
    };
    let answered = matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    let named = !command.whole
        && matches!(
            error.kind(),
            ErrorKind::MissingRequiredArgument
                | ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    // The option a sentence's name ends with, its value left out -- not
    // one given its value, `--for=frobnicate`, which is held whole.
    let unvalued = !command.whole
        && error.kind() == ErrorKind::InvalidValue
        && command
            .words
            .last()
            .is_some_and(|word| word.starts_with('-') && !word.contains('='));
    (!answered && !named && !unvalued).then(|| {
        format!(
            "{}: `{}` is not a command atomos takes: {}",
            command.at,
            command.words.join(" "),
            atomos_error::said(&error).trim_end()
        )
    })
}
