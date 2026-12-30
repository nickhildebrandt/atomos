// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __coverage` and `__properties`: what a
//! coverage run measured, judged against the lists, and the names it
//! leaves the property tests out by, declared for the tree; the driver runs
//! them (`atomos_ci::coverage`).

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

/// `__properties`: the names the coverage stage leaves the property tests
/// out by, which the coverage stage asks and no person types (CLI-006).
pub static PROPERTIES: Command = Command {
    description: "Says the name of each property test of the index of the repository ROOT, a \
                  line each: the words the coverage stage leaves them out by. Fails, naming \
                  each at its place, where one would leave out another test too.",
    shown: false,
    operands: &[Operand::new(
        Argument::new("ROOT", Kind::Path),
        Arity::One,
        "the repository whose index is read",
    )],
    exits: grammar::TASK_EXITS,
    ..Command::named(
        "__properties",
        "Name the property tests the coverage stage leaves out",
    )
};
