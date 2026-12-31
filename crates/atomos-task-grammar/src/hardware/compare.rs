// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask trend verify`: one desktop's records held
//! against another's, declared for the tree; the driver runs them
//! (`atomos_ci::hardware::compare`).

use atomos_arguments::{Argument, Command, Example, Exit, Flag, Kind, Relation};

use crate::grammar::{CANDIDATE, DONE, FAILED, USAGE};

/// `--reference`: the reference's trend.
pub static REFERENCE: Flag = Flag::long(
    "reference",
    "the reference's trend: the desktop held against, GNOME's frozen records",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--again`: a second trend of the candidate's image.
pub static AGAIN: Flag = Flag::long(
    "again",
    "a second trend of the candidate's image, whose distance from the first is the day's noise",
)
.takes(Argument::new("FILE", Kind::Path));

/// A trend that mixes images, or a second trend of another image.
pub static MIXED_EXIT: Exit = Exit {
    status: 65,
    meaning: "if a trend mixes images, or the second trend is of another image than the candidate's",
};

/// A trend that could not be read.
pub static UNREAD_EXIT: Exit = Exit {
    status: 74,
    meaning: "if a trend could not be read",
};

/// `trend verify`: two trends held against each other.
pub static VERIFY: Command = Command {
    description: "Each figure both trends hold for a claim is compared by the Hodges-Lehmann \
                  estimate and its exact 99 % interval against the figure's least change, \
                  raised to the candidate's own noise where --again names a second trend of its \
                  image: better, equal within noise, worse or undecided; a figure one trend \
                  lacks is said not comparable.",
    flags: &[&REFERENCE, &CANDIDATE, &AGAIN],
    relations: &[
        Relation::AtLeastOne(&[&REFERENCE]),
        Relation::AtLeastOne(&[&CANDIDATE]),
    ],
    examples: &[Example {
        line: "cargo xtask trend verify --reference gnome.jsonl --candidate atomos.jsonl",
        says: "atomos's records held against GNOME's, figure by figure",
    }],
    exits: &[&DONE, &FAILED, &USAGE, &MIXED_EXIT, &UNREAD_EXIT],
    ..Command::named(
        "verify",
        "Hold one desktop's trend against another's, figure by figure",
    )
};

/// The noun `trend`.
pub static TREND: Command = Command {
    commands: &[&VERIFY],
    ..Command::named(
        "trend",
        "A machine's records of its claims, held against another desktop's",
    )
};
