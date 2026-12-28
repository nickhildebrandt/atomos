// SPDX-License-Identifier: Apache-2.0

//! The launcher's command line, `atomos-bus-launch SCOPE [--monitored]`:
//! the bus it serves, `system` or `session`, and whether it is a test
//! image's, which anybody may monitor (the coordinator's P2). It is read by
//! its tree in `atomos-arguments`' model before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other command
//! line is refused in GNU's words with the usage status. Here, beside the
//! launcher's work, so that its program (`atomos-bus-launch`) and the
//! broker's tests, which play the launcher, read the one tree; the bus's
//! unit for its socket starts it (`dbus.socket`).

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, Flag, Operand, Program, SUCCESS, USAGE,
};

use super::{BROKER_ENDED, HIDDEN, UNHANDED, UNSTARTED};
use crate::broker::Scope;

/// The launcher's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// [`UNHANDED`], `EX_USAGE` of sysexits(3): systemd handed no socket.
pub static NO_SOCKET: Exit = Exit {
    status: UNHANDED,
    meaning: "systemd handed no socket: it was started otherwise than by its socket's unit",
};

/// [`UNSTARTED`], `EX_UNAVAILABLE`: the broker could not be started or
/// told the bus.
pub static NOT_STARTED: Exit = Exit {
    status: UNSTARTED,
    meaning: "the broker could not be started or told the bus",
};

/// [`BROKER_ENDED`], `EX_SOFTWARE`: the broker ended, for the unit to start
/// the bus again.
pub static ENDED: Exit = Exit {
    status: BROKER_ENDED,
    meaning: "the broker ended; the unit starts the bus again",
};

/// [`HIDDEN`], `EX_CONFIG`: the machine's processes are hidden from it, its
/// unit being wrong.
pub static PROCESSES_HIDDEN: Exit = Exit {
    status: HIDDEN,
    meaning: "the machine's processes are hidden from it (hidepid=, ProtectProc=)",
};

/// What the launcher ends with: `SIGTERM` or `SIGINT`, the broker ended
/// first; its command line refused; or one of sysexits(3)'s.
static EXITS: [&Exit; 6] = [
    &SUCCESS,
    &USAGE,
    &NO_SOCKET,
    &NOT_STARTED,
    &ENDED,
    &PROCESSES_HIDDEN,
];

/// The place of the scope among the operands.
pub const SCOPE: usize = 0;

/// `--monitored`: a test image's bus, which anybody may monitor.
pub static MONITORED: Flag = Flag::long(
    "monitored",
    "a test image's bus, which anybody may monitor (P2)",
);

/// The program.
static ROOT: Command = Command {
    description: "Takes the bus's listening socket from systemd, compiles the bus's policy, \
                  starts the broker, atomos-bus, confined with its end of the controller, and \
                  judges each connection by its unit before its Hello is answered; it ends \
                  once the broker has, and the broker with it. The bus's unit for its socket \
                  starts it; what it says goes to the journal.",
    flags: &[&MONITORED],
    operands: &[Operand::new(
        Argument::choice::<Scope>("SCOPE"),
        Arity::One,
        "the bus it serves",
    )],
    exits: &EXITS,
    ..Command::named("atomos-bus-launch", "Launch atomos's D-Bus broker")
};

/// The scopes by their words, each its own ([`Scope::word`]).
impl Choice for Scope {
    const NAMES: &'static [&'static [&'static str]] =
        &[&[Scope::System.word()], &[Scope::Session.word()]];
    const VALUES: &'static [Self] = &[Self::System, Self::Session];
}

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, MONITORED, SCOPE};
    use crate::broker::Scope;
    use crate::launcher::Launch;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each scope, with and
    /// without `--monitored` on either side, as the broker's tests start
    /// the launcher (`tests/program.rs`, `Launched::start`). Oracle:
    /// specification (roadmap M22.37, P2; `getopt_long`'s permutation).
    #[test]
    fn the_launcher_is_told_its_bus_and_whether_it_is_a_test_image_s() {
        for scope in [Scope::System, Scope::Session] {
            for (words, monitored) in [
                (vec![scope.word()], false),
                (vec![scope.word(), "--monitored"], true),
                (vec!["--monitored", scope.word()], true),
            ] {
                let invocation =
                    started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
                assert_eq!(invocation.operand::<Scope>(SCOPE), Ok(vec![scope]));
                assert_eq!(invocation.flag(&MONITORED), monitored);
                assert_eq!(Launch::of(&invocation), Some(Launch { scope, monitored }));
            }
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each way the old
    /// reader refused: no scope, an unknown one, an extra operand, an
    /// unknown option. Oracle: specification (GNU's refusals; gnulib's
    /// `argmatch` listing the valid arguments).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing scope operand"),
            (
                &["user"][..],
                "invalid argument 'user' for 'SCOPE'\nValid arguments are:\n  - 'system'\n  - \
                 'session'",
            ),
            (&["system", "x"][..], "extra operand 'x'"),
            (&["system", "-m"][..], "invalid option -- 'm'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-bus-launch {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }
}
