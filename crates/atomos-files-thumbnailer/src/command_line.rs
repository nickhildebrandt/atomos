// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The thumbnailer's command line, `atomos-files-thumbnailer`: no word of
//! its own, read by its tree in `atomos-arguments`' model before it takes
//! a descriptor (the owner, 2026-12-23, D-20261223-0659-4), so that
//! `--help` and `--version` are answered as every program of atomos
//! answers them -- on standard output, only when asked -- and any other
//! word is refused in GNU's words with the usage status. Files's model
//! starts it with no word (`atomos_files_model::thumbnail::ARGUMENTS`);
//! what it reads comes on its descriptors.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};
use atomos_confinement::layers::UNCONFINED;

/// The thumbnailer's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the thumbnailer ends with where it ends by itself: its help or its
/// version said; its help or its version not written, as standard output
/// refused them; its confinement not laid ([`UNCONFINED`], the one status
/// every confined helper names); or its command line refused. Its work's
/// end is its filter's, by a signal (decision 0139).
static EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &UNCONFINED, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Makes a thumbnail of an image Files must not trust: handed the image as \
                  descriptor 0 and its channel as descriptor 1, it confines itself before it \
                  reads a byte, then reads the request, answers the thumbnail or why it made \
                  none, and waits until Files ends it. Files starts it, one for each \
                  thumbnail.",
    exits: &EXITS,
    ..Command::named(
        "atomos-files-thumbnailer",
        "Make a thumbnail of an image for Files",
    )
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
    /// runs with, and an operand and an option, which it refuses. Oracle:
    /// specification (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["photo.jpg"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-files-thumbnailer [\"photo.jpg\"] is refused by its tree: extra operand \
                 'photo.jpg'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--size=256"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-files-thumbnailer [\"--size=256\"] is refused by its tree: unrecognized \
                 option '--size=256'"
            )
        );
    }
}
