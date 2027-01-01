// SPDX-License-Identifier: GPL-3.0-or-later

//! The notification daemon's command line, `atomos-notifications`: no
//! word of its own, read by its tree in `atomos-arguments`' model before
//! it reads its environment (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. What it serves on, and where it keeps what it holds, is
//! its environment's: `DBUS_SESSION_BUS_ADDRESS`, `XDG_STATE_HOME` or
//! `HOME`. Nothing starts it yet: no image lays its user service.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The notification daemon's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the daemon ends with: stopped by `SIGTERM` or `SIGINT`, what it
/// held written; failed, no bus or place for its state or the person's
/// settings, the bus gone or one of its names taken; or its command line
/// refused. The desktop's preferences not read end nothing: it serves on.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Holds every notification and the unread count for the shell, and follows \
                  Do Not Disturb, the person's setting of the desktop's: serves \
                  org.freedesktop.Notifications, org.gtk.Notifications and the shell's \
                  de.ts13.atomos.Notifications1 on the session bus DBUS_SESSION_BUS_ADDRESS \
                  names, keeps what it holds under XDG_STATE_HOME (or HOME's .local/state) and \
                  reads Do Not Disturb under XDG_CONFIG_HOME. \
                  Nothing starts it yet: no image lays its user service. What it says goes to \
                  the journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-notifications",
        "Hold the desktop's notifications for the shell",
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
    /// runs with, and an operand and an option, which it refuses -- words
    /// it ignored and ran the daemon with before. Oracle: specification
    /// (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["replace"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-notifications [\"replace\"] is refused by its tree: extra operand \
                 'replace'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--replace"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-notifications [\"--replace\"] is refused by its tree: unrecognized \
                 option '--replace'"
            )
        );
    }
}
