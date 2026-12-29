// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __acceptance`, the effect stage's runner of
//! its acceptance tests admitted by the memory their machines are given,
//! and of `validate declaration`, what each test declares of its machines
//! held to what its runs measured, declared for the tree; the driver runs
//! them (`atomos_ci::admission`).

use atomos_arguments::{Argument, Arity, Command, Flag, Kind, Operand, Relation};

use crate::grammar;

/// `__acceptance`: the effect stage's runner of its acceptance tests,
/// which the stage starts and no person types (CLI-006); the tests named on
/// standard input, each its deadline in seconds and its name, a tab
/// between, a line each.
pub static ACCEPTANCE: Command = Command {
    shown: false,
    flags: &[&grammar::IGNORED],
    operands: &[
        Operand::new(
            Argument::new("MEMORY", Kind::Path),
            Arity::One,
            "the history of what each test held",
        ),
        Operand::new(
            Argument::new("TIER", Kind::Text).read_as::<String>(),
            Arity::One,
            "the tier the history keeps the runs under",
        ),
        Operand::new(
            Argument::new("JOBS", Kind::Number).read_as::<usize>(),
            Arity::One,
            "how many tests may run at once",
        ),
        Operand::new(
            Argument::new("SCOPE", Kind::Text).read_as::<String>(),
            Arity::One,
            "the control group laid for the run, or - for none",
        ),
        Operand::new(
            Argument::new("DIRECTORY", Kind::Path),
            Arity::One,
            "the run's directory",
        ),
        Operand::new(
            Argument::new("BINARY", Kind::Path),
            Arity::One,
            "the test program",
        ),
        Operand::new(
            Argument::new("RESULTS", Kind::Path),
            Arity::One,
            "where each test's result is written",
        ),
    ],
    exits: grammar::TASK_EXITS,
    ..Command::named(
        "__acceptance",
        "Run the acceptance tests named on standard input, by their machines' memory",
    )
};

/// `--directory`: the directory of the crate a test program is of.
pub static DIRECTORY: Flag = Flag::long(
    "directory",
    "the directory of the crate the test program is of",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--memory`: a history of what each test held at most, given again for
/// each history.
pub static MEMORY: Flag = Flag::long(
    "memory",
    "a memory history the tests' runs were measured in; given once for each",
)
.takes(Argument::new("FILE", Kind::Path))
.repeated();

/// `validate declaration`: what each test of an acceptance test program
/// declares of its machines, held to the most its runs held or reserved at
/// once; attached beneath `validate`.
pub static VALIDATE_DECLARATION: Command = Command {
    description: "Runs each test of the test program FILE, ignored ones too, as far as what \
                  it declares of its machines, and starts no machine; each declaration is then \
                  held to the most the test held or reserved at once in the memory histories \
                  --memory: below it, more than a quarter above it, or never measured, each \
                  listed.",
    flags: &[&DIRECTORY, &MEMORY],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path),
        Arity::One,
        "the acceptance tests' program",
    )],
    relations: &[
        Relation::AtLeastOne(&[&DIRECTORY]),
        Relation::AtLeastOne(&[&MEMORY]),
    ],
    exits: grammar::TASK_EXITS,
    ..Command::named(
        "declaration",
        "List each acceptance test's declared machines against its runs",
    )
};
