// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __affected`: the crates a change reaches,
//! as the affected stage selects them, declared for the tree; the driver
//! runs them (`atomos_ci::affected`).

use atomos_arguments::Command;

use crate::grammar;

/// `__affected`: the crates the change reaches, as the affected stage
/// selects them -- a step a gate or a lane asks, which no person types.
pub static AFFECTED: Command = Command {
    shown: false,
    description: "Says the crates the change since its base reaches, a name a line, * alone for \
                  every crate and nothing for none, the base resolved as every run resolves it \
                  (ATOMOS_AFFECTED_BASE first); or why they could not be said.",
    flags: &[&grammar::REPOSITORY],
    exits: grammar::TASK_EXITS,
    ..Command::named("__affected", "Name the crates the change reaches")
};
