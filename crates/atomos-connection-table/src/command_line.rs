// SPDX-License-Identifier: Apache-2.0

//! The connection table's command line, `atomos-connection-table`: no word
//! of its own, read by its tree in `atomos-arguments`' model before it
//! sizes anything (the owner, 2026-12-23, D-20261223-0659-4), so that
//! `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status -- the table then sized by nobody, the least the build
//! wrote kept. Its unit, `atomos-connection-table.service`, starts it with
//! no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The connection table's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: the table sized for the machine's memory;
/// failed, the memory not known or the table not sized, the least the
/// build wrote kept; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Sizes the kernel's connection table for the memory this machine has, and the \
                  SYN proxy's thresholds for that table, before systemd-sysctl applies the one \
                  and the ruleset loads the other; says the table on standard output, or why \
                  the least the build wrote is kept on standard error. Its unit starts it at \
                  every boot.",
    exits: &EXITS,
    ..Command::named(
        "atomos-connection-table",
        "Size the connection table for this machine's memory",
    )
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
    /// runs with, and an operand and an option, which it refuses -- the
    /// word it refused with its own line before. Oracle: specification
    /// (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["now"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-connection-table [\"now\"] is refused by its tree: extra operand 'now'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--entries=262144"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-connection-table [\"--entries=262144\"] is refused by its tree: \
                 unrecognized option '--entries=262144'"
            )
        );
    }
}
