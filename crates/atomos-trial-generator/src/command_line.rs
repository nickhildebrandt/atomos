// SPDX-License-Identifier: Apache-2.0

//! The trial generator's command line, systemd's calling convention of a
//! generator (systemd.generator(7), "Output directories"):
//! `atomos-trial-generator NORMAL-DIR EARLY-DIR LATE-DIR` -- the three
//! directories systemd hands every generator. It is read by its tree in
//! `atomos-arguments`' model before anything is laid (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other command
//! line is refused in GNU's words with the usage status. The convention's
//! other form, one directory standing for all three, is an operand count
//! of alternatives the model does not hold yet (queue/04-argumentspieces);
//! until it does, the generator takes the three systemd hands it, as it
//! took them before its tree. It writes into the first directory alone.

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, Kind, Operand, Program, SUCCESS, USAGE,
};

/// The trial generator's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What it ends with: what it was to lay laid, or nothing to lay; a
/// drop-in it was to write not written, which systemd says and goes on
/// past; or its command line refused, nothing laid.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The place of the normal directory among the operands, the one the
/// generator writes into.
pub const NORMAL: usize = 0;

/// The program.
static ROOT: Command = Command {
    description: "On a boot systemd-boot counts -- a version on trial -- lays the image's \
                  drop-in over each unit that stops the machine when it fails, and over \
                  emergency and rescue mode, so that the machine starts again instead, a try \
                  counted off (decision 0067). systemd runs it as a generator before it loads \
                  a unit, at every start and every reload, handing it its three output \
                  directories. It writes into the first; \
                  what it says goes to the kernel's log.",
    operands: &[
        Operand::new(
            Argument::new("NORMAL-DIR", Kind::Path),
            Arity::One,
            "the directory of generated units of a unit's own priority, \
             /run/systemd/generator, which the drop-ins are written into",
        ),
        Operand::new(
            Argument::new("EARLY-DIR", Kind::Path),
            Arity::One,
            "the directory of generated units over every other, \
             /run/systemd/generator.early; never written",
        ),
        Operand::new(
            Argument::new("LATE-DIR", Kind::Path),
            Arity::One,
            "the directory of generated units under every other, \
             /run/systemd/generator.late; never written",
        ),
    ],
    exits: &EXITS,
    ..Command::named(
        "atomos-trial-generator",
        "Start a version on trial again where a unit would stop it",
    )
};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::faults;
    use atomos_testkit_programs::command_line::started;

    use super::{COMMAND_LINE, NORMAL};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the three directories
    /// systemd hands, as the QEMU test's probe
    /// (`crates/atomos-testkit-machines/tests/qemu/setup_entry.rs`) runs it too.
    /// Oracle: specification (systemd.generator(7): three output
    /// directories, the first the normal one).
    #[test]
    fn the_generator_is_read_with_its_three_directories() {
        let systemd = [
            "/run/systemd/generator",
            "/run/systemd/generator.early",
            "/run/systemd/generator.late",
        ];
        let probe = [
            "/run/generator",
            "/run/generator.early",
            "/run/generator.late",
        ];
        for words in [systemd, probe] {
            let invocation = started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(
                invocation.operand::<PathBuf>(NORMAL),
                Ok(vec![PathBuf::from(words[0])])
            );
            assert_eq!(invocation.operands.len(), words.len());
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- no
    /// directory, an empty one, one, two, four. Oracle: specification
    /// (GNU's refusals, coreutils' words).
    #[test]
    fn a_command_line_of_no_directory_or_too_many_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing normal-dir operand"),
            (
                &["", "b", "c"][..],
                "invalid argument '' for 'NORMAL-DIR': an empty path",
            ),
            (&["a"][..], "missing early-dir operand"),
            (&["a", "b"][..], "missing late-dir operand"),
            (&["a", "b", "c", "d"][..], "extra operand 'd'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-trial-generator {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }
}
