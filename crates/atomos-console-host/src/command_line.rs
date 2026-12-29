// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Console's host service's command line, `atomos-console-host`: no
//! word of its own, read by its tree in `atomos-arguments`' model before
//! it reads its environment (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. Its user unit, which the modules write and the session
//! bus activates, starts it with no word: a start line the modules' tests
//! read by this tree.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The Console's host service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: idle, or its session ended; failed, no
/// session bus named or the bus failed; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Starts the person's shell on the host for the Console, whose window is \
                  sandboxed, and hands back its terminal: on the session bus that \
                  DBUS_SESSION_BUS_ADDRESS names, as de.ts13.atomos.ConsoleHost, until a minute \
                  passes without a call once no shell it started runs. The session bus starts \
                  it as the person's user service; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-console-host",
        "Start the person's shells for the Console",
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
            started(&COMMAND_LINE, &["/bin/sh"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-console-host [\"/bin/sh\"] is refused by its tree: extra operand '/bin/sh'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--shell=/bin/sh"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-console-host [\"--shell=/bin/sh\"] is refused by its tree: unrecognized \
                 option '--shell=/bin/sh'"
            )
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them). Oracle: specification (the tree, by which the
    /// program reads its words).
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(
            read.places,
            ["/usr/lib/systemd/user/atomos-console-host.service"]
        );
    }
}
