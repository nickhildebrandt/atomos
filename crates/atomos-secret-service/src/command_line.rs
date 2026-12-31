// SPDX-License-Identifier: Apache-2.0

//! The Secret Service's command line, `atomos-secret-service`: no word of
//! its own, read by its tree in `atomos-arguments`' model before anything
//! starts (the owner, 2026-12-23, D-20261223-0659-4), so that `--help`
//! and `--version` are answered as every program of atomos answers them
//! and any other word is refused in GNU's words with the usage status. The
//! person's service manager starts it as the unit atomos-modules writes
//! says (`atomos_modules::desktop::secrets_unit`), with no word; the
//! session bus's activation file for its name runs `/bin/false` and hands
//! the start to that unit (`SystemdService=`), so it never starts the
//! program itself.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The Secret Service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: its help or its version said; failed, its
/// session's places, store, bus or socket not had, or the session bus gone
/// -- the end of every run that serves; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Serves the person's secrets, sealed at rest, as the freedesktop.org Secret \
                  Service on the session bus as org.freedesktop.secrets and on a socket of its \
                  own, and answers the Secret portal, until the session bus goes away. The \
                  person's service manager starts it, with the graphical session or for its \
                  bus name; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-secret-service", "Keep the person's secrets")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit_programs::command_line::started;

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
            started(&COMMAND_LINE, &["serve"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-secret-service [\"serve\"] is refused by its tree: extra operand \
                 'serve'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--serve"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-secret-service [\"--serve\"] is refused by its tree: unrecognized \
                 option '--serve'"
            )
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them). Oracle: specification (the tree, by which the
    /// program reads its words).
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit_programs::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(
            read.places,
            ["/usr/lib/systemd/user/atomos-secret-service.service"]
        );
    }
}
