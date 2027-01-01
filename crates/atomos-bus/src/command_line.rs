// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The broker's command line, `atomos-bus`: no word of its own, read by its
//! tree in `atomos-arguments`' model before it takes its controller (the
//! owner, 2026-12-23, D-20261223-0659-4), so that `--help` and `--version`
//! are answered as every program of atomos answers them and any other word
//! is refused in GNU's words with the usage status. Its launcher starts it
//! with [`WORDS`], none ([`crate::launcher`]), its controller at descriptor
//! [`crate::program::CONTROLLER`].

use std::ffi::OsStr;

use atomos_arguments::{Command, Exit, Program, SUCCESS, USAGE};

use crate::program::{BROKEN, FAULT};

/// The broker's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// The words the launcher starts the broker with, after its path: none.
/// Declared once here, beside the tree that reads them, so that what the
/// launcher hands is what the tree's test reads.
pub const WORDS: &[&OsStr] = &[];

/// 64, `EX_USAGE` of sysexits(3): it was started without its controller,
/// by another than its launcher.
pub static UNSTARTED: Exit = Exit {
    status: 64,
    meaning: "started without its controller at descriptor 3: its launcher starts it",
};

/// [`BROKEN`], `EX_OSERR`: its listening socket failed.
pub static SOCKET_BROKEN: Exit = Exit {
    status: BROKEN,
    meaning: "its listening socket failed",
};

/// [`FAULT`], `EX_PROTOCOL`: its launcher never told it the bus, or broke
/// the controller's set.
pub static PROTOCOL_FAULT: Exit = Exit {
    status: FAULT,
    meaning: "its launcher never told it the bus, or said what the controller does not hold",
};

/// What the broker ends with: [`crate::program::RELEASED`], its launcher
/// ended; its command line refused; or one of sysexits(3)'s.
static EXITS: [&Exit; 5] = [
    &SUCCESS,
    &USAGE,
    &UNSTARTED,
    &SOCKET_BROKEN,
    &PROTOCOL_FAULT,
];

/// The program.
static ROOT: Command = Command {
    description: "atomos's own D-Bus broker (decision 0228). Its launcher, atomos-bus-launch, \
                  starts it with its end of the controller at descriptor 3 and the journal's \
                  stream as standard error, and tells it the bus to serve; it reads nothing \
                  else.",
    exits: &EXITS,
    ..Command::named("atomos-bus", "Serve a D-Bus bus for its launcher")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, WORDS};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the words its launcher
    /// starts it with ([`WORDS`], which `launcher::started` hands), and an
    /// operand and an option, which it refuses. Oracle: specification (the
    /// tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_the_launcher_s_words_and_refuses_any_other() {
        let ran = started(&COMMAND_LINE, WORDS).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["serve"])
                .map_err(|why| why.to_string())
                .err()
                .as_deref(),
            Some("atomos-bus [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--system"])
                .map_err(|why| why.to_string())
                .err()
                .as_deref(),
            Some(
                "atomos-bus [\"--system\"] is refused by its tree: unrecognized option '--system'"
            )
        );
    }
}
