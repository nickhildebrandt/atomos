// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask run`, `build part-times` and `__parts`: the
//! effect stage in parts, declared for the tree; the driver runs them
//! (`atomos_ci::partition`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Flag, FromArgument, Kind, Operand, Relation, Unreadable,
};

use crate::grammar::{DONE, FAILED, FOUND, HISTORY, PARTLY, TASK_EXITS, TIER, USAGE};

/// A target of the effect stage, `<crate>/<target>`.
pub const TARGET: Argument = Argument::new("TARGET", Kind::Text).read_as::<String>();

/// `--release-tier`: the release tier's column of the times written,
/// the merge's kept.
pub static RELEASE_TIER: Flag = Flag::long(
    "release-tier",
    "write the release tier's column, from the release host's history, and keep the merge's as \
     ci/effect-times.tsv holds it",
);

/// `build part-times`: the tree's times of the effect stage's tests
/// written from a machine's history.
pub static BUILD_PART_TIMES: Command = Command {
    description: "Answers the file ci/effect-times.tsv on standard output, one of its columns \
                  from the histories of the targets named -- the effect stage's, as cargo \
                  xtask suite list lists them -- in the directory --history, \
                  acceptance-<crate>-<target>.tsv as the stage keeps them, each test's time \
                  the median of its last five passed runs in --tier: the merge's, which \
                  divides the stage into parts, or with --release-tier the release tier's, \
                  measured on the release host, which bounds each acceptance test there; the \
                  other column as the tree's file in the checkout holds it. A target with no \
                  history yet has no times.",
    flags: &[&RELEASE_TIER, &HISTORY, &TIER],
    operands: &[Operand::new(
        TARGET,
        Arity::Some,
        "a target of the effect stage, <crate>/<target>",
    )],
    relations: &[
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIER]),
    ],
    examples: &[
        atomos_arguments::Example {
            line: "cargo xtask build part-times --history target/times --tier release \
                   atomos-cli/qemu",
            says: "the times of the QEMU tests of atomos-cli, from the release tier's runs",
        },
        atomos_arguments::Example {
            line: "cargo xtask build part-times --release-tier --history target/times \
                   --tier release atomos-cli/qemu",
            says: "the release column of the QEMU tests of atomos-cli, from the release \
                   host's runs",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "part-times",
        "Write the times parts are divided by from a machine's history",
    )
};

/// What the verdict over the parts' runs exits with, as one run of the
/// whole stage would: [`PARTLY`] every failure classified, [`FOUND`]
/// something skipped.
pub static VERDICT_EXITS: &[&atomos_arguments::Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE, &FOUND];

/// `run verify`: the one verdict over the runs of a stage's parts.
pub static RUN_VERIFY: Command = Command {
    description: "Reads the events of every part's run, asked in the checkout whose index they \
                  are held to, and exits as one run of the whole stage would: 0 where every \
                  part of one division of one tree ran and passed, 2 where each passed but for \
                  failures its run classified, 4 where something was skipped, and 1 for \
                  anything else: a part missing or twice, runs of different trees, tiers or \
                  divisions, a run cut short, a job that failed.",
    operands: &[Operand::new(
        Argument::new("RUN", Kind::Text).read_as::<String>(),
        Arity::Some,
        "a part's run, its directory under target/ci or a path to it",
    )],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask run verify target/ci/first target/ci/second",
        says: "the one verdict over the two parts' runs",
    }],
    exits: VERDICT_EXITS,
    ..Command::named(
        "verify",
        "Give the one verdict over the runs of a stage's parts",
    )
};

/// The noun `run`: a run of the CI.
pub static RUN: Command = Command {
    commands: &[&RUN_VERIFY],
    ..Command::named("run", "A run of the CI, its record under target/ci")
};

/// `__parts select`: a target's tests of one part, from standard input.
pub static PARTS_SELECT: Command = Command {
    description: "The tests on standard input, a line each, divided by the times in the file \
                  TIMES; the tests of the part answered a line each, and the division appended \
                  as a line of JSON to the file ATOMOS_CI_DIVISION names.",
    operands: &[
        Operand::new(
            Argument::new("INDEX/COUNT", Kind::Text).read_as::<Part>(),
            Arity::One,
            "the part, of how many",
        ),
        Operand::new(TARGET, Arity::One, "the target, <crate>/<target>"),
        Operand::new(
            Argument::new("TIMES", Kind::Path),
            Arity::One,
            "the tree's times of the tests, ci/effect-times.tsv",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named("select", "Divide a target's tests, and say one part's")
};

/// `__parts ran`: the tests a part ran of a target, from standard input.
pub static PARTS_RAN: Command = Command {
    description: "The tests on standard input, a line each, those of TARGET a part ran to \
                  their end, appended as a line of JSON to the file ATOMOS_CI_DIVISION names.",
    operands: &[Operand::new(
        TARGET,
        Arity::One,
        "the target, <crate>/<target>",
    )],
    exits: TASK_EXITS,
    ..Command::named(
        "ran",
        "Write the tests a part ran of a target for the verdict",
    )
};

/// `__parts`: the division of a target's tests, as the effect stage asks.
pub static PARTS: Command = Command {
    shown: false,
    commands: &[&PARTS_SELECT, &PARTS_RAN],
    ..Command::named(
        "__parts",
        "Divide a target's tests into parts, and say a part's tests",
    )
};

/// The most parts a stage is divided into: more than the build VMs a
/// landing could ask at once is no plan.
pub const MOST_PARTS: usize = 16;

/// One part of `count`, numbered from one: `<index>/<count>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Part {
    index: usize,
    count: usize,
}

/// A part that is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a part is <index>/<count>, the index from 1 to the count and the count from 1 to \
     {MOST_PARTS}: not {0:?}"
)]
pub struct Unparted(pub String);

impl Part {
    /// Part `index` of `count`.
    ///
    /// # Errors
    ///
    /// An index outside `1..=count`, or a count outside `1..=MOST_PARTS`.
    pub fn new(index: usize, count: usize) -> Result<Self, Unparted> {
        if (1..=MOST_PARTS).contains(&count) && (1..=count).contains(&index) {
            Ok(Self { index, count })
        } else {
            Err(Unparted(format!("{index}/{count}")))
        }
    }

    /// Its number, from one.
    #[must_use]
    pub const fn index(self) -> usize {
        self.index
    }

    /// How many parts there are.
    #[must_use]
    pub const fn count(self) -> usize {
        self.count
    }
}

impl std::str::FromStr for Part {
    type Err = Unparted;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let number = |word: &str| {
            (!word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| word.parse::<usize>().ok())
                .flatten()
        };
        text.split_once('/')
            .and_then(|(index, count)| Some((number(index)?, number(count)?)))
            .and_then(|(index, count)| Self::new(index, count).ok())
            .ok_or_else(|| Unparted(text.to_owned()))
    }
}

/// A part as a command line names it (`--part`, `__parts select`): read
/// as [`FromStr`](std::str::FromStr) reads it.
impl FromArgument for Part {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| {
                Unreadable::because(format!(
                    "a part is <index>/<count>, the index from 1 to the count and the count \
                     from 1 to {MOST_PARTS}"
                ))
            })
    }
}

impl std::fmt::Display for Part {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.index, self.count)
    }
}
