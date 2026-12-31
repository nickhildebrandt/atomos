// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask exploration` and `__exploration`: the
//! exploration of ground no test asks about, a generator of the driver's
//! registry run from a seed said first and recorded (roadmap M0.25),
//! declared for the tree; the driver runs them (`atomos_ci::explore`).

use atomos_arguments::{Argument, Arity, Command, Example, Flag, Kind, Operand};

use crate::continuous::FINDING_EXITS;
use crate::grammar::{INTO, SEED, TASK_EXITS};

/// `--budget`: how long a generator runs, in whole seconds.
pub static BUDGET: Flag = Flag::long(
    "budget",
    "run the generator for SECONDS, not for its own number of draws or its registered budget",
)
.takes(Argument::new("SECONDS", Kind::Number).read_as::<u64>());

/// `exploration list`: the registry.
pub static LIST: Command = Command {
    description: "Each generator of the exploration's registry, a line each: its name, the test \
                  program that is it, the part of atomos it explores and the kind of trouble it \
                  looks for there.",
    examples: &[Example {
        line: "cargo xtask exploration list",
        says: "every generator the exploration runs",
    }],
    exits: TASK_EXITS,
    ..Command::named("list", "List the exploration's generators")
};

/// `exploration run`: a generator run from a seed of its own, recorded.
pub static RUN: Command = Command {
    description: "Runs the generator's test program from the checkout's root with a seed -- \
                  drawn from the kernel unless --seed gives one, said before anything runs -- \
                  the budget and the file its report is written to; keeps its output and its \
                  report as the run's evidence and appends the run to exploration.tsv in the \
                  directory --into names, target/exploration of the checkout where none is \
                  named. A find, or a run that reached no rare state, exits 4 with its seed and \
                  the command that replays it.",
    flags: &[&SEED, &BUDGET, &INTO],
    operands: &[Operand::new(
        Argument::new("GENERATOR", Kind::Text).read_as::<String>(),
        Arity::One,
        "the generator, by its name in the registry",
    )],
    examples: &[
        Example {
            line: "cargo xtask exploration run projects",
            says: "the projects generator from a fresh seed, recorded in target/exploration",
        },
        Example {
            line: "cargo xtask exploration run projects --seed 42",
            says: "the projects generator again from the seed a find said",
        },
    ],
    exits: FINDING_EXITS,
    ..Command::named(
        "run",
        "Run a generator from a seed said first, and record it",
    )
};

/// `exploration show`: the exploration map.
pub static SHOW: Command = Command {
    description: "The exploration map as the record holds it: for each generator its newest \
                  run -- the part of atomos and the kind of trouble that run said, the day, the \
                  method, the seed and the result.",
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path),
        Arity::Optional,
        "the record, exploration.tsv; target/exploration/exploration.tsv of the checkout where \
         none is named",
    )],
    examples: &[Example {
        line: "cargo xtask exploration show",
        says: "the map of the runs recorded in target/exploration",
    }],
    exits: TASK_EXITS,
    ..Command::named("show", "Show the exploration map from its record")
};

/// The noun `exploration`.
pub static EXPLORATION: Command = Command {
    description: "Exploration of ground no test asks about: a generator draws a case from a \
                  seed, runs it, judges what it did and counts the rare states it reached; a \
                  run that reached none did not explore, and is red as a find is.",
    commands: &[&LIST, &RUN, &SHOW],
    ..Command::named("exploration", "The exploration's generators and their runs")
};

/// The results directory the job's step reads and records in.
pub const RESULTS: Operand = Operand::new(
    Argument::new("RESULTS", Kind::Path),
    Arity::One,
    "the exploration job's results directory",
);

/// `__exploration run`: the exploration job's step.
pub static TURN: Command = Command {
    description: "The generator whose turn it is by the record in RESULTS -- never run, or \
                  else run the longest ago -- run as `exploration run` runs one, from a fresh \
                  seed and for its registered budget unless --budget gives one, recorded in \
                  RESULTS.",
    flags: &[&BUDGET],
    operands: &[RESULTS],
    exits: FINDING_EXITS,
    ..Command::named("run", "Run the generator whose turn it is")
};

/// `__exploration`: what the exploration job's units start.
pub static EXPLORATION_JOB: Command = Command {
    shown: false,
    commands: &[&TURN],
    ..Command::named("__exploration", "Run the exploration job's step")
};
