// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __pdf-corpus`: the PDF engine's corpus laid
//! before the tests that read it, declared for the tree; the driver runs
//! them (`atomos_ci::pdf_corpus`).

use atomos_arguments::{Argument, Arity, Command, Kind, Operand};

use crate::grammar::TASK_EXITS;
use crate::model::Tier;

/// `__corpus list`: the crates whose tests read the corpus.
pub static READERS: Command = Command {
    exits: TASK_EXITS,
    ..Command::named(
        "list",
        "Name the workspace's crates whose tests read the PDF corpus",
    )
};

/// `__corpus lay`: the tier's files laid before the tests that read
/// them.
pub static LAY: Command = Command {
    operands: &[
        Operand::new(
            Argument::new("HISTORY", Kind::Path),
            Arity::One,
            "the history the job's time is kept in",
        ),
        Operand::new(
            Argument::new("KEPT", Kind::Text).read_as::<String>(),
            Arity::One,
            "the tier the time is kept under",
        ),
        Operand::new(
            Argument::choice::<Tier>("TIER"),
            Arity::Optional,
            "the tier whose files are laid: none lays the sample",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "lay",
        "Lay the PDF corpus's files of a tier within the job's deadline",
    )
};

/// `__corpus`: what the stage's script asks before the corpus gates.
pub static PDF_CORPUS: Command = Command {
    shown: false,
    commands: &[&READERS, &LAY],
    ..Command::named(
        "__corpus",
        "Name the PDF corpus's readers, and lay it before them",
    )
};
