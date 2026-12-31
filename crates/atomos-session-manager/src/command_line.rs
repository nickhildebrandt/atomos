// SPDX-License-Identifier: Apache-2.0

//! The session manager's command line, `atomos-session-manager`: no word
//! of its own, read by its tree in `atomos-arguments`' model before
//! anything starts (the owner, 2026-12-23, D-20261223-0659-4), so that
//! `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. systemd starts it as the person, as the unit
//! atomos-modules writes says (`atomos_modules::desktop`'s session
//! manager), with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The session manager's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: its help or its version said; failed, it
/// could not start or a bus it serves on is gone -- the end of every run
/// that serves; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Serves the person's session as org.gnome.SessionManager on the session bus: \
                  holds the apps' inhibitions and hands them to logind, and asks the person \
                  before the session ends, the machine powers off or restarts. systemd starts \
                  it as the person, with the session; what it says goes to the journal, and \
                  it ends only where it cannot go on, for systemd to start it again.",
    exits: &EXITS,
    ..Command::named("atomos-session-manager", "Manage the person's session")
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
    /// runs with, and an operand and an option, which it refuses, where
    /// it ignored them before. Oracle: specification (the tree takes no
    /// word; GNU's refusals).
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
                "atomos-session-manager [\"serve\"] is refused by its tree: extra operand \
                 'serve'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--replace"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-session-manager [\"--replace\"] is refused by its tree: \
                 unrecognized option '--replace'"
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
            ["/etc/systemd/system/atomos-session-manager.service"]
        );
    }
}
