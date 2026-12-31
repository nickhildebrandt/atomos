// SPDX-License-Identifier: Apache-2.0

//! The layers' generator's command line, systemd's calling convention of a
//! generator (systemd.generator(7), "Output directories"):
//! `atomos-layers-generator NORMAL-DIR EARLY-DIR LATE-DIR` -- the three
//! directories systemd hands every generator. It is read by its tree in
//! `atomos-arguments`' model before anything is laid (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other command
//! line is refused in GNU's words with the usage status. As the trial
//! generator does, it takes the three directories systemd hands it, the
//! convention's one-directory form being an operand count of alternatives
//! the model does not hold yet (queue/04-argumentspieces). It writes into
//! the first directory alone.

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, Kind, Operand, Program, SUCCESS, USAGE,
};

/// The layers' generator's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What it ends with: the slices' bounds laid; nothing laid, said at the
/// error level, which systemd says too and goes on past; or its command
/// line refused, nothing laid.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The place of the normal directory among the operands, the one the
/// generator writes into.
pub const NORMAL: usize = 0;

/// The program.
static ROOT: Command = Command {
    description: "Lays the base's floor of memory and the workload's bounds of memory and of \
                  tasks over the two slices, worked out of the machine's memory, what the \
                  image's other slices keep and what the machine holds of its own (decision \
                  0152). systemd runs it as a generator before it loads a unit, at every start \
                  and every reload, handing it its three output directories. It writes into \
                  the first; what it says goes to the kernel's log.",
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
        "atomos-layers-generator",
        "Lay the layers' memory over their slices at every start and reload",
    )
};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, NORMAL};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the three directories
    /// systemd hands. Oracle: specification (systemd.generator(7): three
    /// output directories, the first the normal one).
    #[test]
    fn the_generator_is_read_with_its_three_directories() {
        let words = [
            "/run/systemd/generator",
            "/run/systemd/generator.early",
            "/run/systemd/generator.late",
        ];
        let invocation = started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            invocation.operand::<PathBuf>(NORMAL),
            Ok(vec![PathBuf::from(words[0])])
        );
        assert_eq!(invocation.operands.len(), words.len());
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
                    "atomos-layers-generator {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }
}
