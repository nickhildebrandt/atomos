// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask records`: a run's QEMU tests' records kept
//! as the landed run's, and a run's compared with them, declared for the
//! tree; the driver runs them (`atomos_ci::records`).

use atomos_arguments::{Argument, Arity, Command, Example, Kind, Operand, Relation};

use crate::grammar::{COMMIT, ONLY, TASK_EXITS};

/// `records keep`: a run's records kept as the landed run of a commit.
pub static KEEP: Command = Command {
    description: "Keeps the QEMU tests' records under FROM -- a run's qemu/, a gate's evidence \
                  brought home -- in the store TO as the landed run of --commit, the run kept \
                  before replaced and named in the new run's `replaced`, so that the store \
                  holds a landed run whole at every moment. A commit the store keeps already, \
                  a run that holds no record and a store inside the run are refused; of two \
                  records of one test of one package and program, neither is kept.",
    flags: &[&COMMIT],
    operands: &[
        Operand::new(
            Argument::new("FROM", Kind::Path),
            Arity::One,
            "the directory of the run's records, kept from",
        ),
        Operand::new(
            Argument::new("TO", Kind::Path),
            Arity::One,
            "the store of the landed run's records, kept to",
        ),
    ],
    relations: &[Relation::AtLeastOne(&[&COMMIT])],
    examples: &[Example {
        line: "cargo xtask records keep --commit 9cf6fc58702 target/atomos-ci/run/qemu landed",
        says: "the run's records kept in the store landed as the landed run of 9cf6fc58702",
    }],
    exits: TASK_EXITS,
    ..Command::named("keep", "Keep a run's records as the landed run's")
};

/// `records show`: each test's time split against the landed run's.
pub static SHOW: Command = Command {
    description: "Says, for every test or the one --only names, how its time in the run TO \
                  differs from its time in the landed run FROM -- the store's directory of its \
                  commit -- split into what is new, slower, quicker or gone, and what no part \
                  of the records explains, the five adding up to the difference; beside each, \
                  where each run ran and the load it met. A test one run kept no record of is \
                  said, and not split.",
    flags: &[&ONLY],
    operands: &[
        Operand::new(
            Argument::new("FROM", Kind::Path),
            Arity::One,
            "the landed run's records, compared from",
        ),
        Operand::new(
            Argument::new("TO", Kind::Path),
            Arity::One,
            "the run's records, compared to",
        ),
    ],
    examples: &[Example {
        line: "cargo xtask records show landed/9cf6fc58702 target/atomos-ci/run/qemu",
        says: "each test's time split against the landed run of 9cf6fc58702",
    }],
    exits: TASK_EXITS,
    ..Command::named("show", "Split each test's time against the landed run's")
};

/// The noun `records`.
pub static NOUN: Command = Command {
    description: "The landed run's records of the QEMU tests are kept by commit, as the base \
                  the next runs are compared with (roadmap M0.518): whether anything that was \
                  there before became slower.",
    commands: &[&KEEP, &SHOW],
    ..Command::named("records", "The QEMU tests' records, kept and compared")
};
