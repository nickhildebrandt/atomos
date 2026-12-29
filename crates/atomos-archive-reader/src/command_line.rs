// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The archive reader's command line, `atomos-archive-reader`: no word of
//! its own, read by its tree in `atomos-arguments`' model before it takes
//! a descriptor (the owner, 2026-12-23, D-20261223-0659-4), so that
//! `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. The Archive Manager's engine starts it with no word
//! (`atomos_archive_manager_model::reading::ARGUMENTS`); what it reads
//! comes on its descriptors.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};
use atomos_confinement::layers::UNCONFINED;

/// The archive reader's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the reader ends with where it ends by itself: its help or its
/// version said; its help or its version not written, as standard output
/// refused them; its confinement not laid ([`UNCONFINED`], the one status
/// every confined helper names); or its command line refused. Its work's
/// end is its filter's, by a signal (decision 0139).
static EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &UNCONFINED, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Reads an archive the Archive Manager must not trust: handed the archive as \
                  descriptor 0 and its channel as descriptor 1, it confines itself before it \
                  reads a byte, then tells the archive's format, lists it and decodes the \
                  entries asked for until the engine ends it. The Archive Manager's engine \
                  starts it, one for each open archive.",
    exits: &EXITS,
    ..Command::named(
        "atomos-archive-reader",
        "Read an archive for the Archive Manager",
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
            started(&COMMAND_LINE, &["archive.tar"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-archive-reader [\"archive.tar\"] is refused by its tree: extra operand \
                 'archive.tar'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--list"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-archive-reader [\"--list\"] is refused by its tree: unrecognized option \
                 '--list'"
            )
        );
    }
}
