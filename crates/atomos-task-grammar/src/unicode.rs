// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask build unicode`: the files of the Unicode
//! Character Database the width tables are generated from, declared for the
//! tree; the driver runs them (`atomos_ci::unicode`).

use atomos_arguments::{Argument, Command, Example, Flag, Kind, Relation};

use crate::grammar::TASK_EXITS;

/// `--files`: the directory the database's files were fetched into.
pub static FILES: Flag = Flag::long(
    "files",
    "the directory the database's files were fetched into, as sources.tsv names them",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `build unicode`: the database's files taken in, and the width table
/// written from them; attached beneath `build`.
pub static BUILD_UNICODE: Command = Command {
    description: "Checks each file sources.tsv names, fetched by hand from www.unicode.org into \
                  the directory named, against its SHA-256 as published; only where every one \
                  agrees writes each as the tree holds it, records each held SHA-256, and \
                  writes the width table again from them.",
    flags: &[&FILES],
    relations: &[Relation::AtLeastOne(&[&FILES])],
    examples: &[Example {
        line: "cargo xtask build unicode --files ~/ucd-18.0.0",
        says: "Unicode 18.0.0's files taken in from where they were fetched",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "unicode",
        "Take in the database's files, checked, and write the width table",
    )
};
