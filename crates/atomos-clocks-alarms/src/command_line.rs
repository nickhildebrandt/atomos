// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The alarm service's command line, `atomos-clocks-alarms`: no word of
//! its own, read by its tree in `atomos-arguments`' model before GLib or
//! anything else starts (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. `GApplication` is handed no word of the process's
//! (`program::served`). Its user unit, its D-Bus activation and its
//! desktop entry start it with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The alarm service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: idle, its alarms and timers kept; failed,
/// its clocks not watched, its file not read or the service not started;
/// or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Keeps a person's alarms and timers and rings them while Clocks is closed, \
                  waking the machine for them, and serves the Clocks' interface on the session \
                  bus until it is idle. The session bus or the person's session starts it; what \
                  it says goes to the journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-clocks-alarms",
        "Keep and ring the Clocks' alarms and timers",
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
    /// runs with, and an operand and GLib's own option, which it refuses.
    /// Oracle: specification (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["alarm"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-clocks-alarms [\"alarm\"] is refused by its tree: extra operand 'alarm'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--gapplication-service"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-clocks-alarms [\"--gapplication-service\"] is refused by its tree: \
                 unrecognized option '--gapplication-service'"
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
            ["/usr/lib/systemd/user/atomos-clocks-alarms.service"]
        );
    }
}
