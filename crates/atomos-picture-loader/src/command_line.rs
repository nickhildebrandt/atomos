// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The decode helper's command line, `atomos-picture-loader`: no word of
//! its own, read by its tree in `atomos-arguments`' model before anything
//! else -- before it takes its descriptors and confines itself -- (the
//! owner, 2026-12-23, D-20261223-0659-4), so that `--help` and `--version`
//! are answered as every program of atomos answers them and any other word
//! is refused in GNU's words with the usage status.
//!
//! Its standard output is its channel to the program that started it:
//! the help and the version go there only where they are asked for, and a
//! refusal goes to its standard error. Its one starter,
//! `atomos_picture::client::Loader` (`start` and `start_copied`), starts it
//! with no word ([`atomos_picture::client::ARGUMENTS`]).

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};
use atomos_confinement::layers::UNCONFINED;

/// The decode helper's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the helper ends with: its work over, or nothing handed to work on,
/// and said; its help or its version not written; its confinement not
/// laid ([`UNCONFINED`], the one status every confined helper names); or
/// its command line refused. Every other end is its filter's, a signal.
static EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &UNCONFINED, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Decodes a picture a program must not trust, confined, and answers each \
                  request for a frame of it on its channel. It is handed the picture as \
                  descriptor 0, its channel as descriptor 1 and the program's standard error \
                  as descriptor 2; it takes them, confines itself, and only then reads the \
                  picture. The program that shows the picture starts it, through \
                  atomos_picture::client::Loader.",
    exits: &EXITS,
    ..Command::named("atomos-picture-loader", "Decode a picture, confined")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::COMMAND_LINE;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, which it
    /// runs with, and an operand and an option, which it refuses, where
    /// it ignored them before. Oracle: specification (the tree takes no
    /// word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["picture.png"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-picture-loader [\"picture.png\"] is refused by its tree: extra operand \
                 'picture.png'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--size"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-picture-loader [\"--size\"] is refused by its tree: unrecognized \
                 option '--size'"
            )
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (its one starter, the
    /// client's start of it, for a file and for a sealed copy alike).
    /// Oracle: specification (the tree reads the words the client starts
    /// it with as a command to run).
    #[test]
    fn the_client_s_start_of_it_is_read_by_its_tree() {
        started(&COMMAND_LINE, atomos_picture::client::ARGUMENTS)
            .unwrap_or_else(|why| panic!("{why}"));
    }
}
