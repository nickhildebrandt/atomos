// SPDX-License-Identifier: Apache-2.0

//! The print service's command line, `atomos-printd`: no word of its own,
//! read by its tree in `atomos-arguments`' model before anything starts
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. systemd
//! starts it for its socket as its unit says
//! ([`crate::serving::SERVICE_UNIT`]), with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The print service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: ended, nobody having asked for a minute and
/// no job left; failed, its socket or its state directory not there or its
/// socket shut down; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Serves IPP to the machine's programs on the socket systemd hands it as its \
                  standard input, and prints each job over IPPS on a printer of the device \
                  directory, keeping the job's document in the state directory systemd names \
                  until the job is over. It ends once nobody asked for a minute and no job is \
                  left. systemd starts it for its socket; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-printd", "Serve the machine's printing")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::{started, unit_commands};

    use super::COMMAND_LINE;
    use crate::serving::SERVICE_UNIT;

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
            Some("atomos-printd [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--print"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-printd [\"--print\"] is refused by its tree: unrecognized option \
                 '--print'"
            )
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line of its
    /// unit). Oracle: specification (systemd.service(5)'s command line, read
    /// by the tree as a command to run).
    #[test]
    fn every_start_line_of_its_unit_is_read_by_its_tree() {
        let lines = unit_commands(SERVICE_UNIT, "ExecStart").unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(lines.len(), 1, "{SERVICE_UNIT}");
        for (_, words) in lines {
            let (program, words) = words
                .split_first()
                .unwrap_or_else(|| panic!("{SERVICE_UNIT}"));
            assert!(
                program.ends_with(&format!("/{}", COMMAND_LINE.root.name)),
                "{program}"
            );
            started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
        }
    }
}
