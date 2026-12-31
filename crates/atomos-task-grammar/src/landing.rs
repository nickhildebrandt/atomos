// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask landing verify`: the verdict a landing
//! moves develop by, declared for the tree; the driver runs them
//! (`atomos_ci::landing`).

use atomos_arguments::{Argument, Arity, Command, Example, Kind, Operand, Relation};

use crate::grammar::{DONE, FAILED, FOUND, ONTO, PARTLY, TREE, USAGE};

/// What the verdict exits with: 0 proven, 2 proven with every failure
/// classified, 4 a check did not run, 1 not proven.
pub static VERDICT_EXITS: &[&atomos_arguments::Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE, &FOUND];

/// `landing verify`: the verdict over the runs named, whether they prove
/// the tree for the landing's tier.
pub static LANDING_VERIFY: Command = Command {
    description: "Says whether the runs whose evidence is named prove the tree for the feature \
                  tier, landing onto the commit --onto names: each run of that tree, unnarrowed, \
                  judged against that commit or one before it, the runs' jobs covering the \
                  tier's plan, every failure classified and named. Asked in the repository \
                  whose history holds the commit.",
    flags: &[&TREE, &ONTO],
    operands: &[Operand::new(
        Argument::new("RUN", Kind::Path).read_as::<String>(),
        Arity::Some,
        "a run's evidence, its directory",
    )],
    relations: &[
        Relation::AtLeastOne(&[&TREE]),
        Relation::AtLeastOne(&[&ONTO]),
    ],
    examples: &[Example {
        line: "cargo xtask landing verify --tree TREE --onto COMMIT target/ci/1797700000-1",
        says: "whether that run proves the tree landing onto the commit",
    }],
    exits: VERDICT_EXITS,
    ..Command::named(
        "verify",
        "Say whether runs prove a tree for the landing's tier",
    )
};

/// The noun `landing`.
pub static LANDING: Command = Command {
    commands: &[&LANDING_VERIFY],
    ..Command::named(
        "landing",
        "A tree moved onto develop, by the runs that prove it",
    )
};
