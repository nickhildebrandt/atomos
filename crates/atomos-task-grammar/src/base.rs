// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask base`: the commit a change is compared
//! with, declared for the tree; the driver runs them (`atomos_ci::base`).

use atomos_arguments::{Command, Example};

use crate::grammar;

/// `base show`: the change's base, as a run resolves it.
pub static SHOW: Command = Command {
    description: "Says the object a comparison with the change's base reads and, after a tab, \
                  the base said -- the one ATOMOS_AFFECTED_BASE names, else Git's history's -- \
                  or why there is none and how to give one.",
    flags: &[&grammar::REPOSITORY],
    examples: &[Example {
        line: "cargo xtask base show",
        says: "the base a run here would compare with",
    }],
    exits: grammar::TASK_EXITS,
    ..Command::named("show", "Show the change's base a run compares with")
};

/// The noun `base`.
pub static BASE: Command = Command {
    commands: &[&SHOW],
    ..Command::named("base", "The commit a change is compared with")
};
