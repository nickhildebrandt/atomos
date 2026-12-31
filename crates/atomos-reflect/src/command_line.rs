// SPDX-License-Identifier: Apache-2.0

//! The reflector's command line, `atomos-reflect PROTOCOL TABLE`: the
//! protocol an instance reflects, `mdns` or `ssdp`, and the path of the
//! table the build wrote, read by its tree in `atomos-arguments`' model
//! before anything starts (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other command line is refused in GNU's words with
//! the usage status. Each instance's unit starts it with its protocol and
//! `/usr/lib/atomos/reflect/table.json` (`atomos_modules::reflect`).

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, Kind, Operand, Program, SUCCESS, USAGE,
};

use crate::serving::{Protocol, RESTART};

/// The reflector's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 75, `EX_TEMPFAIL`: a card appeared, vanished or was numbered anew, and
/// the reflector ends for its unit to start it anew ([`RESTART`]).
pub static RESTARTED: Exit = Exit {
    status: RESTART,
    meaning: "a network card changed; the reflector ends to be started anew",
};

/// What the reflector ends with: `SIGTERM`; a table it cannot read or that
/// is refused, or a socket it cannot open; its command line refused; or a
/// card changed.
static EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &USAGE, &RESTARTED];

/// The place of the protocol among the operands.
pub const PROTOCOL: usize = 0;

/// The place of the table's path among the operands.
pub const TABLE: usize = 1;

/// The program.
static ROOT: Command = Command {
    description: "Passes multicast DNS or SSDP from one network a router provides into \
                  another only where the firewall lets that network's clients reach what is \
                  announced, and their questions back, as the build's table says. systemd \
                  starts one instance for each protocol, atomos-reflect@mdns.service and \
                  atomos-reflect@ssdp.service; what it says goes to the journal.",
    operands: &[
        Operand::new(
            Argument::choice::<Protocol>("PROTOCOL"),
            Arity::One,
            "the protocol this instance reflects",
        ),
        Operand::new(
            Argument::new("TABLE", Kind::Path),
            Arity::One,
            "the reflector's table, as the build wrote it",
        ),
    ],
    exits: &EXITS,
    ..Command::named(
        "atomos-reflect",
        "Reflect multicast DNS or SSDP between networks",
    )
};

/// The protocols by their words, each its instance's name
/// ([`Protocol::word`]).
impl Choice for Protocol {
    const NAMES: &'static [&'static [&'static str]] = &[&["mdns"], &["ssdp"]];
    const VALUES: &'static [Self] = &[Self::Mdns, Self::Ssdp];
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::{Choice, faults};
    use atomos_testkit_programs::command_line::started;

    use super::{COMMAND_LINE, PROTOCOL, TABLE};
    use crate::serving::Protocol;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each protocol with
    /// its table, as its unit and the isolation test's script
    /// (`tests/fixtures/isolation/within.sh`) start it. Oracle:
    /// specification (decision 0284: one instance for each protocol, named
    /// by its word).
    #[test]
    fn each_protocol_is_named_by_its_word_and_read_with_its_table() {
        for (place, protocol) in Protocol::VALUES.iter().enumerate() {
            assert_eq!(Protocol::NAMES[place], [protocol.word()]);
            let invocation = started(
                &COMMAND_LINE,
                &[protocol.word(), "/usr/lib/atomos/reflect/table.json"],
            )
            .unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(
                invocation.operand::<Protocol>(PROTOCOL),
                Ok(vec![*protocol])
            );
            assert_eq!(
                invocation.operand::<PathBuf>(TABLE),
                Ok(vec![PathBuf::from("/usr/lib/atomos/reflect/table.json")])
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no operand, the table
    /// missing, an unknown protocol, an empty path, one operand too many.
    /// Oracle: specification (GNU's refusals: coreutils' missing and extra
    /// operand, gnulib's `argmatch` listing the valid arguments).
    #[test]
    fn a_command_line_that_names_no_protocol_and_table_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing protocol operand"),
            (&["mdns"][..], "missing table operand"),
            (
                &["dns", "/table.json"][..],
                "invalid argument 'dns' for 'PROTOCOL'\nValid arguments are:\n  - 'mdns'\n  - \
                 'ssdp'",
            ),
            (
                &["ssdp", ""][..],
                "invalid argument '' for 'TABLE': an empty path",
            ),
            (&["ssdp", "/table.json", "more"][..], "extra operand 'more'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-reflect {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }
}
