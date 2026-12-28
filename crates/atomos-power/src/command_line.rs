// SPDX-License-Identifier: Apache-2.0

//! The power service's command line, `atomos-power`: no word of its own,
//! read by its tree in `atomos-arguments`' model before anything starts
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. systemd
//! starts it as its unit says ([`crate::program::UNIT`]), with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The power service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: stopped, its loop ended as asked; failed,
/// its socket not bound or its loop broken; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Writes the power profile a person chooses to what the machine's hardware \
                  has, holds power-saver while the battery is low, powers the machine off at \
                  an empty battery, and answers de.ts13.atomos.Power on its socket. systemd \
                  starts it; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-power", "Keep the machine's power profile")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::{started, unit_commands};

    use super::COMMAND_LINE;
    use crate::program::UNIT;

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
            started(&COMMAND_LINE, &["run"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-power [\"run\"] is refused by its tree: extra operand 'run'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--quiet"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-power [\"--quiet\"] is refused by its tree: unrecognized option '--quiet'"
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
