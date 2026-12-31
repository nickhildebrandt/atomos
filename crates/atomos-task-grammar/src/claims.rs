// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __claims`: the claims a run's machine tests
//! judged, counted by `atomos-claims`, declared for the tree; the driver
//! runs them (`atomos_ci::task::claims`).

use atomos_arguments::{Argument, Arity, Command, Kind, Operand};

use crate::grammar;

/// `__claims counted`: the claims a run's machine tests judged, counted.
pub static COUNTED: Command = Command {
    operands: &[
        Operand::new(
            Argument::new("RECORDS", Kind::Path),
            Arity::One,
            "the run's directory of QEMU tests' records",
        ),
        Operand::new(
            Argument::new("RAN", Kind::Number).read_as::<usize>(),
            Arity::One,
            "the number of acceptance test targets the stage ran",
        ),
    ],
    exits: grammar::TASK_EXITS,
    ..Command::named(
        "counted",
        "Count the claims a run's machine tests judged, by kind",
    )
};

/// `__claims`: the effect stage's count of its claims, which the stage
/// starts and no person types (CLI-006).
pub static NOUN: Command = Command {
    shown: false,
    commands: &[&COUNTED],
    ..Command::named("__claims", "The claims a run's machine tests judged")
};
