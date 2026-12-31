// SPDX-License-Identifier: Apache-2.0

//! The Network Manager's command line: `atomos-network-manager reconcile`,
//! the reconciler, or `atomos-network-manager engine`, a link's engine,
//! read by its tree in `atomos-arguments`' model before anything starts
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other command line is refused in GNU's words with the usage status.
//!
//! Two commands, the reconciler one of them, not the reconciler at no word
//! with `engine` beside it: a root with commands beneath it names one with
//! its first word and runs nothing itself, so that a word no command has is
//! refused as an unknown command, never taken for the work of the root,
//! and the help lists the program's two ways as two commands.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The Network Manager's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What it ends with: the reconciler stopped, or an engine's connection
/// ended by the reconciler; the kernel, the plan, the socket or the store
/// not reached, or an engine that could not serve -- handed another count
/// of descriptors than its one connection, or cut off; or its command
/// line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `reconcile`: the reconciler, which systemd starts.
pub static RECONCILE: Command = Command {
    description: "Drives the kernel's links, addresses, routes and rules towards the network \
                  plan the image holds, and serves its model on \
                  de.ts13.atomos.NetworkManager. systemd starts it, handing back the model a \
                  restart kept; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("reconcile", "Keep the machine's network as its plan says")
};

/// `engine`: a link's engine, one for each connection the reconciler makes
/// to the engines' socket.
pub static ENGINE: Command = Command {
    description: "Parses a link's protocols on the sockets the reconciler hands it, confined, \
                  on the one connection systemd handed it (Accept=yes); what it says goes to \
                  its standard error, which systemd connects to the journal.",
    exits: &EXITS,
    ..Command::named("engine", "Serve one link's protocols for the reconciler")
};

/// The program.
static ROOT: Command = Command {
    description: "The atomos Network Manager, the one writer of the machine's links, their \
                  addresses, routes and rules (decision 0121).",
    commands: &[&RECONCILE, &ENGINE],
    exits: &EXITS,
    ..Command::named("atomos-network-manager", "Keep the machine's network")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit_programs::command_line::started;

    use super::{COMMAND_LINE, ENGINE, RECONCILE};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command. Oracle:
    /// specification (decision 0121's reconciler, roadmap M21.6's engine).
    #[test]
    fn each_command_is_read_by_its_word() {
        for (word, command) in [("reconcile", &RECONCILE), ("engine", &ENGINE)] {
            let invocation = started(&COMMAND_LINE, &[word]).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(invocation.command(), command));
            assert!(invocation.given.is_empty() && invocation.operands.is_empty());
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no command, an
    /// unknown one, an extra operand, an unknown option. Oracle:
    /// specification (GNU's refusals).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing command"),
            (&["run"][..], "unknown command 'run'"),
            (&["engine", "x"][..], "extra operand 'x'"),
            (&["reconcile", "--now"][..], "unrecognized option '--now'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-network-manager {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }
}
