// SPDX-License-Identifier: Apache-2.0

//! The portal front end's command line, `atomos-portal`: no word of its
//! own, read by its tree in `atomos-arguments`' model before anything
//! starts (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. It is
//! to be the person's `atomos-portal.service`, started by systemd for the
//! session bus's first call to its name, with no word; no image lays that
//! unit yet.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The portal front end's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: ended, the bus having closed the
/// connection; failed, the session's bus not named or not reached, dconf
/// not followed, its name another's or the bus broken; or its command line
/// refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Serves org.freedesktop.portal.Desktop on the session bus \
                  DBUS_SESSION_BUS_ADDRESS names: the person's desktop settings as dconf holds \
                  them and the trash, to each app as the unit it runs in shows it, until the \
                  bus closes the connection. systemd starts it for the bus name's first call; \
                  what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-portal", "Serve the desktop's portals")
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
            Some("atomos-portal [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--replace"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-portal [\"--replace\"] is refused by its tree: unrecognized option \
                 '--replace'"
            )
        );
    }
}
