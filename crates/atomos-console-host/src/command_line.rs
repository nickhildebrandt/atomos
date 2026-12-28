// SPDX-License-Identifier: GPL-3.0-or-later

//! The Console's host service's command line, `atomos-console-host`: no
//! word of its own, read by its tree in `atomos-arguments`' model before
//! it reads its environment (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. Its user unit, `data/atomos-console-host.service`, which
//! the session bus activates, starts it with no word.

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
    use atomos_testkit::command_line::{started, unit_commands};

    use super::COMMAND_LINE;

    /// The service's unit, as the image is to install it.
    const UNIT: &str = include_str!("../data/atomos-console-host.service");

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

    /// Verifies: REQ-ARG-17. Technique: partition (every start line of its
    /// unit). Oracle: specification (systemd.service(5)'s command line, read
    /// by the tree as a command to run).
    #[test]
    fn every_start_line_of_its_unit_is_read_by_its_tree() {
        let lines = unit_commands(UNIT, "ExecStart").unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(lines.len(), 1, "{UNIT}");
        for (_, words) in lines {
            let (program, words) = words.split_first().unwrap_or_else(|| panic!("{UNIT}"));
            assert!(
                program.ends_with(&format!("/{}", COMMAND_LINE.root.name)),
                "{program}"
            );
            started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
        }
    }
}
