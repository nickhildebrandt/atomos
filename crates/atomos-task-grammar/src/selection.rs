// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __selection`: the per-test function map
//! measured, and the choice of tests by it replayed over lanes' changes,
//! declared for the tree; the driver runs them (`atomos_ci::selection`).
//! Hidden: no stage selects by the map yet (roadmap M0.614), and the replay
//! that would let one is run by hand, as a measurement's instrument.

use atomos_arguments::{Argument, Command, Flag, Kind, Relation};

use crate::grammar::{TASK_EXITS, WITHIN};
use crate::programs::{JOBS, MACHINE_BOUND};

/// `--recording`: the recording of the step whose tests are measured.
pub static RECORDING: Flag = Flag::long(
    "recording",
    "the recording of the test step whose programs' tests are measured",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--targets`: the test programs measured.
pub static TARGETS: Flag = Flag::long(
    "targets",
    "the test programs measured, one path a line of FILE",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--run`: where the coverage runs are made.
pub static RUN: Flag = Flag::long("run", "make each test's coverage run in DIRECTORY")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `--tools`: the coverage build's tools.
pub static TOOLS: Flag = Flag::long(
    "tools",
    "the directory holding the coverage build's llvm-profdata and llvm-cov",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--map`: the per-test function map.
pub static MAP: Flag = Flag::long(
    "map",
    "the per-test function map: written by measure, read by backtest",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--blocks`: the lanes' changes replayed.
pub static BLOCKS: Flag = Flag::long(
    "blocks",
    "the lanes' changes replayed, a row each: the lane, its base and the commit it handed",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--reach`: the crates a change's files reach.
pub static REACH: Flag = Flag::long(
    "reach",
    "the crates each file reaches, as crate-level affected chooses them",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--reds`: the reds the lanes' gates recorded.
pub static REDS: Flag = Flag::long(
    "reds",
    "the reds the lanes' gates recorded, a row each: the lane, the crate, the program, the test",
)
.takes(Argument::new("FILE", Kind::Path));

/// `__selection measure`: every recorded test run alone in a coverage
/// build, and the functions it ran written as the tree's map.
pub static MEASURE: Command = Command {
    description: "Every test of the test programs --targets names, from the step --recording holds, \
                  run alone in a coverage build within --within seconds, --jobs at once, its \
                  runs made in --run with the tools of --tools: the functions each ran, keyed \
                  by Git's name of the tree, written to --map. A test that needs the machine's \
                  network (--machine-bound) runs there.",
    flags: &[
        &RECORDING,
        &TARGETS,
        &MACHINE_BOUND,
        &RUN,
        &TOOLS,
        &JOBS,
        &WITHIN,
        &MAP,
    ],
    relations: &[
        Relation::AtLeastOne(&[&RECORDING]),
        Relation::AtLeastOne(&[&TARGETS]),
        Relation::AtLeastOne(&[&MACHINE_BOUND]),
        Relation::AtLeastOne(&[&RUN]),
        Relation::AtLeastOne(&[&TOOLS]),
        Relation::AtLeastOne(&[&JOBS]),
        Relation::AtLeastOne(&[&WITHIN]),
        Relation::AtLeastOne(&[&MAP]),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "measure",
        "Measure the functions each recorded test runs, alone",
    )
};

/// `__selection backtest`: the lanes' changes chosen by the map and by
/// crate, and held against the reds their gates recorded.
pub static BACKTEST: Command = Command {
    description: "Each change of --blocks chosen by the map of --map and by the crates --reach \
                  says it reaches, and the reds --reds recorded held against both: what each \
                  choice runs and what it would have missed. A map of another tree than the \
                  change's base is refused.",
    flags: &[&MAP, &BLOCKS, &REACH, &REDS],
    relations: &[
        Relation::AtLeastOne(&[&MAP]),
        Relation::AtLeastOne(&[&BLOCKS]),
        Relation::AtLeastOne(&[&REACH]),
        Relation::AtLeastOne(&[&REDS]),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "backtest",
        "Replay the choice of tests by the map over lanes' changes",
    )
};

/// `__selection`: the per-test function map and its replay.
pub static SELECTION: Command = Command {
    shown: false,
    commands: &[&BACKTEST, &MEASURE],
    ..Command::named(
        "__selection",
        "Measure the per-test function map, and replay the choice of tests by it",
    )
};
