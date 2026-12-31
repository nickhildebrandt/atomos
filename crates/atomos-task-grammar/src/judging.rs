// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask validate times`, `history`, `deadline` and
//! `__deadlines`: the tasks over a machine's history of times, declared for
//! the tree; the driver runs them (`atomos_ci::judging`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Flag, FromArgument, Kind, Operand, Relation, Unreadable,
};

use crate::grammar::{FLOOR, HISTORY, RECORDS, TASK_EXITS, TIER, TREE};

/// `--phases`: the history of the QEMU tests' phases.
pub static PHASES: Flag = Flag::long(
    "phases",
    "add each QEMU test's phases to the history in FILE, naming the phase that grew",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--elapsed`: the seconds a run the shell script timed took.
pub static ELAPSED: Flag = Flag::long(
    "elapsed",
    "the seconds the run took, a finite number such as 12.34",
)
.takes(Argument::new("SECONDS", Kind::Text).read_as::<Seconds>());

/// `--result`: how a run came out, as the history keeps it.
pub static RESULT: Flag = Flag::long(
    "result",
    "how the run came out, the word the history keeps: ok, failed, hung...",
)
.takes(Argument::new("RESULT", Kind::Text).read_as::<String>());

/// `--name`: what a row of a history is the time of.
pub static NAME: Flag = Flag::long(
    "name",
    "what the run was, the name the history keeps it under: a step's or a test's",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<String>());

/// `--unmeasured`: the deadline of a name no run counts for.
pub static UNMEASURED: Flag = Flag::long(
    "unmeasured",
    "the deadline of a name no run counts for, in whole seconds",
)
.takes(Argument::new("SECONDS", Kind::Number));

/// `--counted`: the results of the runs a deadline is drawn from.
pub static COUNTED: Flag = Flag::long("counted", "the results whose runs count, a space between")
    .takes(Argument::new("RESULTS", Kind::Text).read_as::<String>());

/// `--tree-times`: the tree's times of the effect stage's tests, whose
/// release column bounds a test the history holds no counted run of.
pub static TREE_TIMES: Flag = Flag::long(
    "tree-times",
    "the tree's times of the tests, ci/effect-times.tsv: a name no run counts for is given \
     three times its release column's time as a test of --release-target, else three times \
     the column's longest, never above --unmeasured",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--release-target`: the target whose tests the names are, as the times' file
/// names it.
pub static RELEASE_TARGET: Flag = Flag::long(
    "release-target",
    "the target the names are tests of, <crate>/<target>, as --tree-times names it",
)
.takes(crate::partition::TARGET);

/// One history, the object of a command over it.
pub const ONE_HISTORY: Operand = Operand::new(
    Argument::new("HISTORY", Kind::Path),
    Arity::One,
    "the machine's history of the stages' times",
);

/// The histories of several machines.
pub const HISTORIES: Operand = Operand::new(
    Argument::new("HISTORY", Kind::Path),
    Arity::Some,
    "a machine's history of the stages' times, in a directory of the machine's name",
);

/// `validate times`: a run's times on a tree judged against a machine's
/// history.
pub static VALIDATE_TIMES: Command = Command {
    description: "Judges the run's results on standard input, a test or a job a line -- its \
                  name, its seconds, its result -- against the history --history, kept under \
                  --tier, on the tree --tree; with the run's records of its QEMU tests \
                  --records and the history of their phases --phases, the phase that grew is \
                  named, and each test's phases are added to that history.",
    flags: &[&HISTORY, &TIER, &TREE, &RECORDS, &PHASES],
    relations: &[
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIER]),
        Relation::Requires(&RECORDS, &PHASES),
        Relation::Requires(&PHASES, &RECORDS),
    ],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask validate times --history times.tsv --tier release --tree c7",
        says: "the results on standard input judged against the release tier's runs, on the \
               tree c7",
    }],
    exits: TASK_EXITS,
    ..Command::named("times", "Judge a run's times, read on standard input")
};

/// `history verify`: a history's times judged as its runs were.
pub static HISTORY_VERIFY: Command = Command {
    flags: &[&TIER],
    operands: &[ONE_HISTORY],
    relations: &[Relation::AtLeastOne(&[&TIER])],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Judge a history's times as each of its runs was judged",
    )
};

/// `history show`: stage 1's processor time over the machines' histories.
pub static HISTORY_SHOW: Command = Command {
    description: "Says stage 1's processor time over the whole runs of the commit tier the \
                  histories kept since its bound last stepped: their count on each machine, \
                  the least and the most, their level and spread, and the level and three \
                  spreads against the bound in force, as the repository's index writes it; \
                  and the same in each band of the machine's load a core. Exits 1 where no \
                  run was kept since.",
    operands: &[HISTORIES],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask history show build1/stages.tsv build3/stages.tsv",
        says: "stage 1's figure over the runs of the two machines",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "show",
        "Say stage 1's processor time over the machines' histories",
    )
};

/// `history add`: a run the shell script timed kept in its history.
pub static HISTORY_ADD: Command = Command {
    description: "Keeps a row in the history HISTORY as the driver keeps every row: ended now, \
                  under --tier and on --tree, the fields it does not measure unsaid. A history \
                  of an older form is left behind, kept aside, and begun anew.",
    flags: &[&TIER, &TREE, &ELAPSED, &RESULT, &NAME],
    operands: &[ONE_HISTORY],
    relations: &[
        Relation::AtLeastOne(&[&TIER]),
        Relation::AtLeastOne(&[&TREE]),
        Relation::AtLeastOne(&[&ELAPSED]),
        Relation::AtLeastOne(&[&RESULT]),
        Relation::AtLeastOne(&[&NAME]),
    ],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask history add steps.tsv --tier feature --tree c1 --elapsed 12.3 \
               --result ok --name build",
        says: "a step of 12.3 s that passed, kept",
    }],
    exits: TASK_EXITS,
    ..Command::named("add", "Keep a run the shell script timed in its history")
};

/// The noun `history`.
pub static HISTORY_NOUN: Command = Command {
    commands: &[&HISTORY_ADD, &HISTORY_SHOW, &HISTORY_VERIFY],
    ..Command::named("history", "A machine's history of the stages' times")
};

/// `deadline verify`: stage histories replayed against the jobs'
/// deadlines.
pub static DEADLINE_VERIFY: Command = Command {
    operands: &[HISTORIES],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Replay stage histories against the deadlines of the jobs",
    )
};

/// The noun `deadline`.
pub static DEADLINE: Command = Command {
    commands: &[&DEADLINE_VERIFY],
    ..Command::named("deadline", "The deadline a job is held to")
};

/// `__deadlines`: the deadline of each name on standard input.
pub static DEADLINES: Command = Command {
    shown: false,
    flags: &[
        &HISTORY,
        &TIER,
        &FLOOR,
        &UNMEASURED,
        &COUNTED,
        &TREE_TIMES,
        &RELEASE_TARGET,
    ],
    relations: &[
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIER]),
        Relation::AtLeastOne(&[&FLOOR]),
        Relation::AtLeastOne(&[&UNMEASURED]),
        Relation::AtLeastOne(&[&COUNTED]),
        Relation::Requires(&TREE_TIMES, &RELEASE_TARGET),
        Relation::Requires(&RELEASE_TARGET, &TREE_TIMES),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__deadlines",
        "Say the deadline of each name on standard input",
    )
};

/// The seconds a run took, as `--elapsed` reads them: a finite number.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seconds(pub f64);

impl FromArgument for Seconds {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|text| text.parse::<f64>().ok())
            .filter(|seconds| seconds.is_finite())
            .map(Self)
            .ok_or_else(|| Unreadable::because("not a finite number of seconds"))
    }
}
