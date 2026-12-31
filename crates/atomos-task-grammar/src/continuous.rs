// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask campaign`, `__continuous` and `__mutation`:
//! the router's continuous testing and the way its finds come back,
//! declared for the tree; the driver runs them (`atomos_ci::continuous`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Example, Exit, Flag, FromArgument, Kind, Operand, Relation,
    Unreadable,
};

use crate::grammar::{self, TASK_EXITS};

/// `--revision`: the commit of the repository whose table is read.
pub static REVISION: Flag = Flag::long(
    "revision",
    "the commit whose table of jobs is read, as Git names it",
)
.takes(Argument::new("COMMIT", Kind::Text).read_as::<String>());

/// What a command exits with that names what a person must look at.
pub static FINDING_EXITS: &[&Exit] = &[
    &grammar::DONE,
    &grammar::FAILED,
    &grammar::USAGE,
    &grammar::FOUND,
];

/// `campaign verify`: the router's jobs' last good runs, held to a day.
pub static VERIFY: Command = Command {
    description: "Reads ci/continuous-jobs.tsv as the commit of the repository holds it, and \
                  says each of the router's jobs, fuzzing and mutation, with the age of its \
                  last good run; a job whose last good run ended more than a day ago, or that \
                  has none, is warned of by name (rule C-CONTINUOUS-1). It fails no gate: no \
                  change of a block mends a job's age.",
    flags: &[&grammar::REPOSITORY, &REVISION],
    relations: &[
        Relation::AtLeastOne(&[&grammar::REPOSITORY]),
        Relation::AtLeastOne(&[&REVISION]),
    ],
    examples: &[Example {
        line: "cargo xtask campaign verify --repository . --revision develop",
        says: "each router job's last good run, as develop records it",
    }],
    exits: FINDING_EXITS,
    ..Command::named(
        "verify",
        "Name each router job whose last good run is older than a day",
    )
};

/// `campaign prune`: the survivors of code that is gone struck from
/// their table.
pub static PRUNE: Command = Command {
    description: "Strikes from ci/mutants-survived.tsv every survivor of code that is gone -- \
                  a file the checkout no longer has, or a function its file no longer names -- \
                  by the import's own rule, with no results, and says each file's once; the \
                  rest of the table stays as it was. The commit that takes code away runs it, \
                  so that no row of the lists names what the tree no longer has (rule \
                  C-LISTS-3).",
    examples: &[Example {
        line: "cargo xtask campaign prune",
        says: "the survivors' table without the rows of code that is gone",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "prune",
        "Strike the survivors of code that is gone from their table",
    )
};

/// The noun `campaign`.
pub static CAMPAIGN: Command = Command {
    description: "Fuzzing and mutation run on the router's VM around the clock, in none of \
                  the three stages (decision 0059); what they find comes back into the \
                  repository by their own job.",
    commands: &[&PRUNE, &VERIFY],
    ..Command::named("campaign", "The router's campaigns of fuzzing and mutation")
};

/// The results directory a command of the router's reads.
pub const RESULTS: Operand = Operand::new(
    Argument::new("RESULTS", Kind::Path),
    Arity::One,
    "the router's results directory",
);

/// `__continuous import`: the router's finds brought into the checkout.
pub static IMPORT: Command = Command {
    operands: &[RESULTS],
    exits: FINDING_EXITS,
    ..Command::named("import", "Bring the router's finds into the checkout")
};

/// `__continuous record`: a campaign that ended, recorded.
pub static RECORD: Command = Command {
    operands: &[
        RESULTS,
        Operand::new(
            Argument::new("TARGET", Kind::Text).read_as::<String>(),
            Arity::One,
            "the fuzz target the campaign ran",
        ),
        Operand::new(
            Argument::new("REVISION", Kind::Text).read_as::<String>(),
            Arity::One,
            "the revision of the targets it ran, seven to forty hexadecimal digits",
        ),
        Operand::new(
            Argument::new("OUTCOME", Kind::Choice(&ENDED)),
            Arity::One,
            "how it ended",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named("record", "Record a campaign that ended in the results")
};

/// `__continuous`: what the router's units start.
pub static CONTINUOUS: Command = Command {
    shown: false,
    commands: &[&IMPORT, &RECORD],
    ..Command::named(
        "__continuous",
        "Bring the router's finds in, and record its campaigns",
    )
};

/// What the mutation job's step exits with: 5 where every crate is done at
/// its key and nothing ran ([`NOTHING_TO_DO`]).
pub static MUTATION_EXITS: &[&Exit] = &[
    &grammar::DONE,
    &grammar::FAILED,
    &grammar::USAGE,
    &NOTHING_TO_DO,
];

/// 5: every crate done at its key, nothing run; in the program's table
/// (the grammar's `EXITS`).
pub static NOTHING_TO_DO: Exit = Exit {
    status: 5,
    meaning: "if every crate is done at its key: nothing was run",
};

/// `__mutation run`: the mutation job's step.
pub static MUTATION_RUN: Command = Command {
    description: "The next part of the workspace's mutants the plan names -- the crates by \
                  risk, each run again only where what decides its mutants moved -- run in \
                  copies of the checkout and recorded in the results' mutation.tsv. I/N names \
                  this machine's share of the plan where several machines run it.",
    operands: &[
        Operand::new(
            Argument::new("RESULTS", Kind::Path),
            Arity::One,
            "the mutation job's results directory",
        ),
        Operand::new(
            Argument::new("SHARE", Kind::Text).read_as::<Share>(),
            Arity::Optional,
            "this machine's share of the plan, I/N, I below N",
        ),
    ],
    exits: MUTATION_EXITS,
    ..Command::named("run", "Run the next part of the workspace's mutants")
};

/// `__mutation yield`: the mutation job's units frozen while a gate claims
/// the machine.
pub static MUTATION_YIELD: Command = Command {
    operands: &[Operand::new(
        Argument::new("CLAIMS", Kind::Path),
        Arity::One,
        "the directory the gates' claims on the machine are made in",
    )],
    exits: TASK_EXITS,
    ..Command::named(
        "yield",
        "Freeze the mutation job while a gate claims the machine",
    )
};

/// `__mutation`: what the mutation job's units start.
pub static MUTATION: Command = Command {
    shown: false,
    commands: &[&MUTATION_RUN, &MUTATION_YIELD],
    ..Command::named("__mutation", "Run the mutation job's steps")
};

/// The words a campaign's end is named by on the command line, the words
/// its record writes (`atomos_ci::continuous::campaigns::Ended`, held to
/// them by its test): it completed, or it failed.
pub const ENDED: [&[&str]; 2] = [&["completed"], &["failed"]];

/// A machine's share of the mutation plan, `i/n`, `i` below `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share(pub usize, pub usize);

impl FromArgument for Share {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        String::from_argument(word)?
            .split_once('/')
            .and_then(|(index, count)| Some((index.parse().ok()?, count.parse().ok()?)))
            .filter(|(index, count): &(usize, usize)| index < count)
            .map(|(index, count)| Self(index, count))
            .ok_or_else(|| Unreadable::because("no share I/N, I below N"))
    }
}
