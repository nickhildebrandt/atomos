// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The settings daemon's command line, `atomos-settingsd`: no word of its
//! own, read by its tree in `atomos-arguments`' model before anything
//! starts (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. What it
//! is handed comes in its environment: its buses, and the compositor's
//! connection (`WAYLAND_SOCKET`). Nothing starts it yet; the compositor is
//! to, as a role (roadmap M22.71), with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The settings daemon's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: its help or its version said; failed, it
/// could not start or a bus or connection it serves on is gone -- the end
/// of every run that serves; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Keeps the person's session's power -- the panel's brightness, the dim, the \
                  lock, the dark display and the suspend of an absence, the lid and the \
                  battery's warnings, logind's inhibitors honoured -- and hosts Bluetooth for \
                  Settings and the shell, on the buses its environment names and the \
                  compositor's connection it is handed (WAYLAND_SOCKET). Nothing starts it yet: \
                  the compositor is to, as a role of the person's graphical session (roadmap \
                  M22.71). What it says goes to the journal, and it ends only where it cannot \
                  go on, to be started again.",
    exits: &EXITS,
    ..Command::named("atomos-settingsd", "Keep the session's settings")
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
            started(&COMMAND_LINE, &["power"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-settingsd [\"power\"] is refused by its tree: extra operand 'power'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--replace"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-settingsd [\"--replace\"] is refused by its tree: unrecognized option \
                 '--replace'"
            )
        );
    }
}
