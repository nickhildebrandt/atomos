// SPDX-License-Identifier: Apache-2.0

//! The realtime grant's command line, `atomos-realtime`: no word of its
//! own, read by its tree in `atomos-arguments`' model before anything
//! starts (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. systemd
//! starts it as the unit atomos-modules writes says
//! (`atomos_modules::desktop::realtime`), with no word. The system bus's
//! activation file for its name (`atomos_modules::desktop::realtime_bus_file`)
//! runs `/bin/false` and hands the start to that unit (`SystemdService=`):
//! it never starts the program itself, and passes it no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The realtime grant's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: ended, its bus having ended; failed, its
/// bus not reached, its name another's or a call to the bus broken; or its
/// command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Grants a bounded realtime scheduling policy to a thread of a caller's own on \
                  the system bus, over RealtimeKit's interface, the caller judged by the bus's \
                  pidfd of it, within a limit of calls and of threads held at realtime for \
                  each user, and demotes threads that starve ordinary ones. It connects to the \
                  system bus, or to the one DBUS_SYSTEM_BUS_ADDRESS names, and serves until \
                  the bus ends. systemd starts it for its name's first call; what it says goes \
                  to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-realtime", "Grant realtime scheduling")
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
            Some("atomos-realtime [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--system"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-realtime [\"--system\"] is refused by its tree: unrecognized option \
                 '--system'"
            )
        );
    }
}
