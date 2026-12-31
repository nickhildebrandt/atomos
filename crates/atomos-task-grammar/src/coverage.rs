// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __coverage`: what a coverage run measured,
//! judged against the lists, declared for the tree; the driver runs them
//! (`atomos_ci::coverage`).

use atomos_arguments::{Argument, Arity, Command, Kind, Operand};

use crate::grammar;

/// `__coverage`: what a coverage run measured judged against the lists,
/// which the coverage stage starts and no person types (CLI-006).
pub static COVERAGE: Command = Command {
    shown: false,
    operands: &[
        Operand::new(
            Argument::new("EXPORTS", Kind::Text).read_as::<String>(),
            Arity::One,
            "the run's lcov exports, a `:` between",
        ),
        Operand::new(
            Argument::new("RAN", Kind::Text).read_as::<String>(),
            Arity::One,
            "what ran: host or machines",
        ),
    ],
    exits: grammar::TASK_EXITS,
    ..Command::named(
        "__coverage",
        "Judge what a coverage run measured against the lists",
    )
};
