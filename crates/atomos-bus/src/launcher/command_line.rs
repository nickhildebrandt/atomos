// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The launcher's command line, `atomos-bus-launch system [--monitored]`
//! or `atomos-bus-launch session USER-ID [--monitored]`: the bus it
//! serves -- the machine's, or the person's of that user ID, its unit's
//! instance -- and whether it is a test image's, which anybody may monitor
//! (the coordinator's P2). It is read by its tree in `atomos-arguments`'
//! model before anything starts (the owner, 2026-12-23,
//! D-20261223-0659-4), so that `--help` and `--version` are answered as
//! every program of atomos answers them and any other command line is
//! refused in GNU's words with the usage status. Here, beside the
//! launcher's work, so that its program (`atomos-bus-launch`) and the
//! broker's tests, which play the launcher, read the one tree; the bus's
//! unit for its socket starts it (`dbus.socket`).

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, Kind, Operand, Program, SUCCESS, USAGE,
};

use super::{BROKER_ENDED, HIDDEN, POLICY_REFUSED, UNHANDED, UNSTARTED};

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

/// [`HIDDEN`] and [`POLICY_REFUSED`], `EX_CONFIG`: the machine's processes
/// are hidden from it, its unit being wrong, or the bus's policy does not
/// compile, the machine's files being wrong.
pub static MISCONFIGURED: Exit = Exit {
    status: HIDDEN,
    meaning: "the machine's processes are hidden from it (hidepid=, ProtectProc=), or the \
              bus's policy does not compile",
};

const _: () = assert!(HIDDEN == POLICY_REFUSED);

/// What the launcher ends with: `SIGTERM` or `SIGINT`, the broker ended
/// first; its command line refused; or one of sysexits(3)'s.
static EXITS: [&Exit; 6] = [
    &SUCCESS,
    &USAGE,
    &NO_SOCKET,
    &NOT_STARTED,
    &ENDED,
    &MISCONFIGURED,
];

/// The place of the person's user ID among `session`'s operands.
pub const PERSON: usize = 0;

/// `--monitored`: a test image's bus, which anybody may monitor.
pub static MONITORED: Flag = Flag::long(
    "monitored",
    "a test image's bus, which anybody may monitor (P2)",
);

/// `system`: the machine's system bus.
pub static SYSTEM: Command = Command {
    description: "Serves the machine's system bus on the socket systemd hands it.",
    flags: &[&MONITORED],
    exits: &EXITS,
    ..Command::named("system", "Serve the system bus")
};

/// `session USER-ID`: the session bus of a person, whose names it starts
/// as the person's units of the system's manager.
pub static SESSION: Command = Command {
    description: "Serves the session bus of the person of USER-ID on the socket systemd hands \
                  it, and starts the names its service files name as the person's units of \
                  the system's manager.",
    flags: &[&MONITORED],
    operands: &[Operand::new(
        Argument::new("USER-ID", Kind::Number).read_as::<u32>(),
        Arity::One,
        "the person's user ID, the instance of the bus's unit",
    )],
    exits: &EXITS,
    ..Command::named("session", "Serve a person's session bus")
};

/// The program.
static ROOT: Command = Command {
    description: "Takes the bus's listening socket from systemd, compiles the bus's policy, \
                  starts the broker, atomos-bus, confined with its end of the controller, and \
                  judges each connection by its unit before its Hello is answered; it ends \
                  once the broker has, and the broker with it. The bus's unit for its socket \
                  starts it; what it says goes to the journal.",
    commands: &[&SYSTEM, &SESSION],
    exits: &EXITS,
    ..Command::named("atomos-bus-launch", "Launch atomos's D-Bus broker")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::COMMAND_LINE;
    use crate::launcher::{Bus, Launch};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each bus, with and
    /// without `--monitored` on either side, as the bus's units and the
    /// broker's tests start the launcher (`tests/program.rs`). Oracle:
    /// specification (roadmap M22.37, P2; decision 0228, amended
    /// 2026-12-26; `getopt_long`'s permutation).
    #[test]
    fn the_launcher_is_told_its_bus_and_whether_it_is_a_test_image_s() {
        for (words, bus) in [
            (vec!["system"], Bus::System),
            (vec!["session", "1000"], Bus::Session { person: 1000 }),
            (
                vec!["session", "4294967295"],
                Bus::Session { person: u32::MAX },
            ),
        ] {
            for (words, monitored) in [
                (words.clone(), false),
                ([&words[..], &["--monitored"]].concat(), true),
                ([&words[..1], &["--monitored"], &words[1..]].concat(), true),
            ] {
                let invocation =
                    started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
                assert_eq!(
                    Launch::of(&invocation),
                    Some(Launch { bus, monitored }),
                    "{words:?}"
                );
            }
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each way the old
    /// reader refused: no bus, an unknown one, a session of no person or
    /// of a user ID that is none, an extra operand, an unknown option.
    /// Oracle: specification (GNU's refusals).
    #[test]
    fn a_command_line_it_does_not_take_is_refused() {
        for words in [
            &[][..],
            &["user"][..],
            &["session"][..],
            &["session", "--monitored"][..],
            &["session", "+1000"][..],
            &["session", "4294967296"][..],
            &["session", ""][..],
            &["system", "1000"][..],
            &["system", "--monitored", "x"][..],
            &["system", "-m"][..],
        ] {
            assert!(started(&COMMAND_LINE, words).is_err(), "{words:?}");
        }
        assert_eq!(
            started(&COMMAND_LINE, &["system", "-m"])
                .map_err(|why| why.to_string())
                .err()
                .as_deref(),
            Some(
                "atomos-bus-launch [\"system\", \"-m\"] is refused by its tree: invalid option -- 'm'"
            )
        );
    }
}
