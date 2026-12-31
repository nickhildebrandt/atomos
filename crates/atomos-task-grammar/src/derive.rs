// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask build derived` and `validate derived`:
//! every file derived where a tree is put together, declared for the tree;
//! the driver runs them (`atomos_ci::derive`).

use atomos_arguments::{Argument, Arity, Command, Example, Kind, Operand, Relation};

use crate::fold::{ANCESTOR, OURS, THEIRS};
use crate::grammar::TASK_EXITS;

/// `build derived`: every derived file written again from the tree, or, as
/// Git's merge driver, a derived file kept as ours had it; attached beneath
/// `build`.
pub static BUILD_DERIVED: Command = Command {
    description: "Writes every file ci/generated.tsv marks derived: again from the tree, each \
                  by its derivation, where it differs, and says the change; a fold's last step. \
                  The table and .gitattributes must name one set of files. With --ancestor, \
                  --ours and --theirs it is the merge driver Git's configuration defines for a \
                  derived file, the one path named: ours's version stands, as the tree it is \
                  derived from is not yet whole, and is derived again once it is.",
    flags: &[&ANCESTOR, &OURS, &THEIRS],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path).read_as::<String>(),
        Arity::Optional,
        "the derived file Git's versions are of, with --ancestor, --ours and --theirs alone",
    )],
    relations: &[
        // Git's three versions, given together or not at all.
        Relation::Requires(&ANCESTOR, &OURS),
        Relation::Requires(&OURS, &THEIRS),
        Relation::Requires(&THEIRS, &ANCESTOR),
    ],
    examples: &[
        Example {
            line: "cargo xtask build derived",
            says: "every derived file written again from the tree",
        },
        Example {
            line: "cargo xtask build derived --ancestor %O --ours %A --theirs %B %P",
            says: "the merge driver Git's configuration defines for a derived file",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "derived",
        "Write every derived file again from the tree, or keep ours's in a merge",
    )
};

/// `validate derived`: every derived file held to its derivation, writing
/// nothing; attached beneath `validate`.
pub static VALIDATE_DERIVED: Command = Command {
    description: "Writes nothing, and fails where a file ci/generated.tsv marks derived: is not \
                  what its derivation writes from the tree now, byte for byte, saying the change, \
                  or where the table and .gitattributes name other files.",
    examples: &[Example {
        line: "cargo xtask validate derived",
        says: "every derived file held to what the tree derives",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "derived",
        "Hold every derived file to what the tree derives",
    )
};
