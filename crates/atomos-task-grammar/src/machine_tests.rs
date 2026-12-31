// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __machine-tests`: the machine tests a
//! change reaches, declared for the tree; the driver runs them
//! (`atomos_ci::machine_tests`).

use atomos_arguments::{Command, Flag, Relation};

use crate::bench::BASE;
use crate::grammar;

/// `--programs`: the table of every program's tests, in place of a
/// change's.
pub static PROGRAMS: Flag = Flag::long(
    "programs",
    "say of each program the tests a change to it alone names and reaches, not a change's",
);

/// `__machine-tests`: the machine tests a change reaches -- a step a
/// landing or a lane asks, as it asks `__affected`, which no person types.
pub static MACHINE_TESTS: Command = Command {
    shown: false,
    description: "Says the machine tests the change since its base reaches -- named, or \
                  reached through a shared part -- the base --base names, else \
                  ATOMOS_AFFECTED_BASE's, else Git's; with --programs, of each program the \
                  tests a change to it alone names and reaches; or why they could not be said.",
    flags: &[&grammar::REPOSITORY, &BASE, &PROGRAMS],
    relations: &[Relation::Conflicts(&PROGRAMS, &BASE)],
    exits: grammar::TASK_EXITS,
    ..Command::named(
        "__machine-tests",
        "Name the machine tests the change reaches",
    )
};
