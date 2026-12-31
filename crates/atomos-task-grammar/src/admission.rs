// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __acceptance`, the effect stage's runner of
//! its acceptance tests admitted by the memory their machines are given,
//! declared for the tree; the driver runs them (`atomos_ci::admission`).

use atomos_arguments::{Argument, Arity, Command, Kind, Operand};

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
