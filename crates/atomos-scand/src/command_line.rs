// SPDX-License-Identifier: Apache-2.0

//! The scan service's command line, `atomos-scand`: no word of its own,
//! read by its tree in `atomos-arguments`' model before anything starts
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. systemd
//! starts it for its socket as the unit atomos-modules writes says
//! (`atomos_modules::desktop::scan_service`), with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The scan service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: ended, nobody having asked for a minute;
/// failed, its socket not there or shut down; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Serves the desktop's apps every scanner the machine reaches -- on the local \
                  networks over eSCL, on its USB over IPP over USB -- as \
                  de.ts13.atomos.Scanner on the socket systemd hands it as its standard input, \
                  and ends once nobody asked for a minute. systemd starts it for its socket; \
                  what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-scand", "Serve the machine's scanners")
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
    /// runs with, and an operand and an option, which it refuses. Oracle:
    /// specification (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["serve"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-scand [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--scan"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-scand [\"--scan\"] is refused by its tree: unrecognized option '--scan'")
        );
    }
}
