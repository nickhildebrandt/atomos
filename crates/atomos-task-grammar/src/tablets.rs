// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask build tablets`: libwacom's release archive
//! the drawing tablets' database is generated from, declared for the tree;
//! the driver runs them (`atomos_ci::tablets`).

use atomos_arguments::{Argument, Command, Example, Flag, Kind, Relation};

use crate::grammar::TASK_EXITS;

/// `--release-archive`: libwacom's release archive, as fetched by hand.
pub static ARCHIVE: Flag = Flag::long(
    "release-archive",
    "libwacom's release archive, as fetched from where libwacom.release names it",
)
.takes(Argument::new("FILE", Kind::Path));

/// `build tablets`: the release's archive taken in, checked; attached
/// beneath `build`.
pub static BUILD_TABLETS: Command = Command {
    description: "Checks libwacom's release archive, fetched by hand from where libwacom.release \
                  names it, against its SHA-256 as published, and only where it agrees lays it \
                  in the tree, whole, for the drawing tablets' tables to be read out of.",
    flags: &[&ARCHIVE],
    relations: &[Relation::AtLeastOne(&[&ARCHIVE])],
    examples: &[Example {
        line: "cargo xtask build tablets --release-archive ~/libwacom-2.20.1.tar.xz",
        says: "libwacom 2.20.1's archive taken in from where it was fetched",
    }],
    exits: TASK_EXITS,
    ..Command::named("tablets", "Take in libwacom's release archive, checked")
};
