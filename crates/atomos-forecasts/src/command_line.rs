// SPDX-License-Identifier: Apache-2.0

//! The forecast service's command line, `atomos-forecasts`: no word of its
//! own, read by its tree in `atomos-arguments`' model before it takes the
//! socket systemd hands it (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. Its unit (`data/atomos-forecasts.service`), started by
//! its socket and its timer, starts it with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The forecast service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: idle, or served its longest; failed, no
/// socket or cache directory handed, the accounts not read or the socket
/// broken; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Fetches MET Norway's weather forecasts for the Weather app, a cell of about \
                  2 km at a time, keeps them in the cache directory systemd names for as long \
                  as MET says they are current, and answers de.ts13.atomos.Forecasts on the \
                  socket systemd hands it until a minute passes without a connection. systemd \
                  starts it for its socket and hourly by its timer; what it says goes to the \
                  journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-forecasts",
        "Fetch and keep the weather forecasts of the desktop",
    )
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::{started, unit_started};

    use super::COMMAND_LINE;

    /// The unit that starts the program, as the socket and the timer do.
    const SERVICE_UNIT: &str = include_str!("../data/atomos-forecasts.service");

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, which it
    /// runs with, and an operand and an option with its value, which it
    /// refuses. Oracle: specification (the tree takes no word; GNU's
    /// refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["oslo"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-forecasts [\"oslo\"] is refused by its tree: extra operand 'oslo'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--base", "https://example.net"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-forecasts [\"--base\", \"https://example.net\"] is refused by its tree: \
                 unrecognized option '--base'"
            )
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line of its
    /// service unit, which its socket and its timer start). Oracle:
    /// specification (systemd.service(5)'s command line, read by the tree
    /// as a command to run).
    #[test]
    fn every_start_line_of_its_unit_is_read_by_its_tree() {
        // One line, which its socket and its timer start alike, its command
        // the tree's root and no flag given.
        let invocations = unit_started(SERVICE_UNIT, "ExecStart", &COMMAND_LINE)
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            invocations
                .iter()
                .map(|invocation| (invocation.command().name, invocation.given.len()))
                .collect::<Vec<_>>(),
            [(COMMAND_LINE.root.name, 0)],
            "{SERVICE_UNIT}"
        );
    }
}
