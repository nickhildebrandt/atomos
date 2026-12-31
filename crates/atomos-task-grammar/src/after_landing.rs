// SPDX-License-Identifier: Apache-2.0

//! The commands of the tier after landing's runner, `cargo xtask
//! __after-landing`, and its bisect, `__bisect`, declared for the tree; the
//! driver runs them (`atomos_ci::after_landing`).

use atomos_arguments::{Argument, Command, Exit, Flag, Kind, Operand, Relation};

use crate::grammar;

/// `--develop`: develop's record, the directory the runs after landing
/// keep it in.
pub static DEVELOP: Flag = Flag::long(
    "develop",
    "develop's record: the directory the runs after landing keep it in",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--spool`: the spool the landing writes each move of `develop` into.
pub static SPOOL: Flag = Flag::long(
    "spool",
    "the spool directory the landing writes each move of develop into",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--attention`: the file a line for the duty is appended to, beside
/// what is said.
pub static ATTENTION: Flag = Flag::long(
    "attention",
    "append each line for the duty to FILE too, beside saying it",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--good`: the revision a test passed on, where a bisect begins.
pub static GOOD: Flag = Flag::long("good", "the revision the test passed on, as Git names it")
    .takes(Argument::new("REVISION", Kind::Text).read_as::<String>());

/// `--bad`: the revision a test failed on, where a bisect ends.
pub static BAD: Flag = Flag::long("bad", "the revision the test failed on, as Git names it")
    .takes(Argument::new("REVISION", Kind::Text).read_as::<String>());

/// A run cut at its wall (the driver's `Outcome::Cut`).
pub static CUT: Exit = Exit {
    status: 124,
    meaning: "if the run was cut at its wall: its ended jobs recorded, its log kept and said",
};

/// What a run of the runner, or its bisect's unit, is given: the
/// repository, develop's record, the spool, the runner's target, and the
/// duty's file.
pub static PLACED: &[&Flag] = &[
    &grammar::REPOSITORY,
    &DEVELOP,
    &SPOOL,
    &grammar::INTO,
    &ATTENTION,
];

/// What a run of the runner, or its bisect's unit, must be given.
pub static PLACED_RELATIONS: &[Relation] = &[
    Relation::AtLeastOne(&[&grammar::REPOSITORY]),
    Relation::AtLeastOne(&[&DEVELOP]),
    Relation::AtLeastOne(&[&SPOOL]),
    Relation::AtLeastOne(&[&grammar::INTO]),
];

/// `__after-landing run`: one start of the runner.
pub static RUN: Command = Command {
    description: "Takes every move of develop in the spool into develop's record and judges the \
                  newest develop by the tier after landing, in a fresh tree of it, its builds \
                  in the target --into names, unless the record judged it already.",
    flags: PLACED,
    relations: PLACED_RELATIONS,
    exits: &[
        &grammar::DONE,
        &grammar::FAILED,
        &grammar::USAGE,
        &grammar::AGAIN,
        &CUT,
    ],
    ..Command::named("run", "Judge the newest develop by the tier after landing")
};

/// `__after-landing bisect`: the bisect's unit.
pub static BISECT: Command = Command {
    description: "Bisects each red queued in develop's record, one after another, until none is \
                  left or a move of develop waits in the spool to be judged first.",
    flags: PLACED,
    relations: PLACED_RELATIONS,
    exits: &[
        &grammar::DONE,
        &grammar::FAILED,
        &grammar::USAGE,
        &grammar::AGAIN,
    ],
    ..Command::named("bisect", "Bisect every red queued, one after another")
};

/// `__after-landing overdue`: a move no judging run started after in
/// time, said.
pub static OVERDUE_COMMAND: Command = Command {
    description: "Says a move of develop no judging run started after within three hours.",
    flags: &[&DEVELOP, &SPOOL, &ATTENTION],
    relations: &[
        Relation::AtLeastOne(&[&DEVELOP]),
        Relation::AtLeastOne(&[&SPOOL]),
    ],
    exits: &[
        &grammar::DONE,
        &grammar::FAILED,
        &grammar::USAGE,
        &grammar::FOUND,
    ],
    ..Command::named("overdue", "Say a move of develop no run judged in time")
};

/// `__after-landing`: the runner's units' steps, which no person types.
pub static AFTER_LANDING: Command = Command {
    shown: false,
    commands: &[&RUN, &BISECT, &OVERDUE_COMMAND],
    ..Command::named("__after-landing", "The runner of the tier after landing")
};

/// `__bisect`: the one bisect engine, asked of one test by a person or a
/// lane; what it finds is said, never written for the queue.
pub static BISECT_TEST: Command = Command {
    shown: false,
    description: "Bisects the batches develop's record lists between the revision the test \
                  passed on and the one it failed on, in fresh trees, and says the culprit; \
                  nothing is written into the record.",
    flags: &[&GOOD, &BAD, &grammar::REPOSITORY, &DEVELOP, &grammar::INTO],
    operands: &[Operand::new(
        Argument::new("TEST", Kind::Text).read_as::<String>(),
        atomos_arguments::Arity::One,
        "the test, by its identity: crate/kind/target/test",
    )],
    relations: &[
        Relation::AtLeastOne(&[&GOOD]),
        Relation::AtLeastOne(&[&BAD]),
        Relation::AtLeastOne(&[&grammar::REPOSITORY]),
        Relation::AtLeastOne(&[&DEVELOP]),
        Relation::AtLeastOne(&[&grammar::INTO]),
    ],
    exits: grammar::TASK_EXITS,
    ..Command::named("__bisect", "Find the batch that broke a test")
};
