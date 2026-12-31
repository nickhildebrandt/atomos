// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __recipes`: the recipes the acceptance
//! tests' images need, built before the first test starts, declared for the
//! tree; the driver runs them (`atomos_ci::recipes`).

use atomos_arguments::{Argument, Arity, Command, Kind, Operand};

use crate::grammar::TASK_EXITS;

/// The directory of the target's `tmp/`, where the store every test shares
/// is.
pub const SHARED_OPERAND: Operand = Operand::new(
    Argument::new("SHARED", Kind::Path),
    Arity::One,
    "the target's tmp/, where the store every test shares is",
);

/// `__recipes warm`: every example project's recipes built before the
/// tests.
pub static RECIPES_WARM: Command = Command {
    description: "Runs ATOMOS build --recipes-only on every example project in EXAMPLES, side \
                  by side, each in a cache laid as each test lays its own in SHARED; its time \
                  kept in HISTORY under TIER, never judged, and the store's entries written \
                  down.",
    operands: &[
        Operand::new(
            Argument::new("ATOMOS", Kind::Path),
            Arity::One,
            "the atomos program that builds",
        ),
        Operand::new(
            Argument::new("EXAMPLES", Kind::Path),
            Arity::One,
            "the directory of the example projects",
        ),
        SHARED_OPERAND,
        Operand::new(
            Argument::new("HISTORY", Kind::Path),
            Arity::One,
            "the history the job's time is kept in",
        ),
        Operand::new(
            Argument::new("TIER", Kind::Text).read_as::<String>(),
            Arity::One,
            "the tier the time is kept under",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "warm",
        "Build every example project's recipes into the tests' store",
    )
};

/// `__recipes held`: the store held to what `warm` left.
pub static RECIPES_HELD: Command = Command {
    operands: &[SHARED_OPERAND],
    exits: TASK_EXITS,
    ..Command::named(
        "held",
        "Hold the tests' store of recipes to what the warming left",
    )
};

/// `__recipes`: the acceptance tests' recipes, before them and after.
pub static RECIPES: Command = Command {
    shown: false,
    commands: &[&RECIPES_WARM, &RECIPES_HELD],
    ..Command::named(
        "__recipes",
        "Build the acceptance tests' recipes before them, and hold them after",
    )
};
