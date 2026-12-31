// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask build golden` and `validate golden`: golden
//! files written again by a test's own run, declared for the tree; the
//! driver runs them (`atomos_ci::bless`).

use atomos_arguments::{Argument, Command, Example, Flag, Kind, Relation};

use crate::grammar::{IGNORED, ONLY, TASK_EXITS};

/// `--package`: the package whose test writes the golden files.
pub static PACKAGE: Flag = Flag::long("package", "the package of the test program")
    .takes(Argument::new("CRATE", Kind::Text).read_as::<String>());

/// `--test`: the package's test target that writes them.
pub static TEST: Flag = Flag::long("test", "the package's test target, lib for its unit tests")
    .takes(Argument::new("TEST", Kind::Text).read_as::<String>());

/// `--list`: a list of the files a run wrote.
pub static LIST_FLAG: Flag = Flag::long(
    "list",
    "the list of the files a run wrote, as build golden writes it",
)
.takes(Argument::new("FILE", Kind::Path));

/// `build golden`: a test run with its golden files written, attached
/// beneath `build`.
pub static BUILD_GOLDEN: Command = Command {
    description: "Runs the test target of the package named -- with --only, its one test \
                  of that name, by libtest's filter -- with ATOMOS_BLESS=1, so that it \
                  writes its golden files, then lists every file of the work tree the run \
                  changed, made or took away -- its Git object, or deleted -- in \
                  target/bless/written.tsv, and says the list.",
    flags: &[&IGNORED, &PACKAGE, &TEST, &ONLY],
    relations: &[
        Relation::AtLeastOne(&[&PACKAGE]),
        Relation::AtLeastOne(&[&TEST]),
    ],
    examples: &[
        Example {
            line: "cargo xtask build golden --package atomos-calculator --test translations",
            says: "the calculator's translation template and list of languages written again",
        },
        Example {
            line: "cargo xtask build golden --package atomos-ci --test lib",
            says: "the golden files of the driver's unit tests written again",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "golden",
        "Write a test's golden files by the test's own run, and list them",
    )
};

/// `validate golden`: the files a list names held to where they arrived,
/// attached beneath `validate`.
pub static VALIDATE_GOLDEN: Command = Command {
    description: "Holds each file of a list build golden wrote to the object the list names, \
                  or to not being there where the list says the run took it away.",
    flags: &[&LIST_FLAG],
    relations: &[Relation::AtLeastOne(&[&LIST_FLAG])],
    examples: &[Example {
        line: "cargo xtask validate golden --list target/bless/written.tsv",
        says: "the files a run wrote, held where they were brought back to",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "golden",
        "Hold the golden files a list names to where they arrived",
    )
};
