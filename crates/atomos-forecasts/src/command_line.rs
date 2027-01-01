// SPDX-License-Identifier: Apache-2.0

//! The forecast service's command line, `atomos-forecasts`: no word of its
//! own, read by its tree in `atomos-arguments`' model before it takes the
//! socket systemd hands it (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. Its unit, the desktop module's, started by its socket and
//! its timer, starts it with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The forecast service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: idle, or served its longest; failed, no
/// socket or state directory handed, the accounts not read or the socket
/// broken; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Fetches MET Norway's weather forecasts for the Weather app, a cell of about \
                  2 km at a time, keeps them in the state directory systemd names for as long \
                  as MET says they are current, and answers de.ts13.atomos.Forecasts on the \
                  socket systemd hands it as its standard input until a minute passes without \
                  a connection. systemd starts it for its socket and hourly by its timer; what \
                  it says goes to the journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-forecasts",
        "Fetch and keep the weather forecasts of the desktop",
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
}
