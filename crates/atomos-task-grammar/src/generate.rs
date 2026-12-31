// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask build generated` and `validate generated`:
//! every generated file of the repository, declared for the tree; the
//! driver runs them (`atomos_ci::generate`).

use atomos_arguments::{Argument, Arity, Command, Example, Flag, Kind, Operand};

use crate::grammar::TASK_EXITS;

/// The generators named, or every one: the operand of both commands. A
/// generator's name is no word of the grammar's: the registry's rows,
/// `ci/generated.tsv`, are the one place generators are named, and the run
/// refuses a name none of them gives (the driver's `Error::Unknown`), so that a
/// new generator needs no line here.
pub const GENERATORS: Operand = Operand::new(
    Argument::new("GENERATOR", Kind::Name("generator")).read_as::<String>(),
    Arity::Any,
    "a generator, as a row of ci/generated.tsv names it; every row's command where none is named",
);

/// `--settled`: every generator run a second time after the first, which
/// must write nothing (REQ-CI-796).
pub static SETTLED: Flag = Flag::long(
    "settled",
    "run every generator again, and fail where the second run writes a file",
);

/// `build generated`: every generated file written again, attached beneath
/// `build`.
pub static BUILD_GENERATED: Command = Command {
    description: "Runs the command ci/generated.tsv names for each generated file of the tree: \
                  the driver's own pages, the product's generators by atomos-manual-build, and \
                  every test that writes its golden files, each once. A file written from \
                  outside the tree is named with its command and not run. Every file the run \
                  changed is listed in target/bless/written.tsv, as build golden lists a test's. \
                  A file derived where a tree is put together is named, and left to build \
                  derived. With --settled every generator runs again once the first run held, \
                  and a file the second run writes fails: its generator draws it anew and its \
                  test does not judge it alike its golden, so two trees that each generate \
                  would not agree.",
    flags: &[&SETTLED],
    operands: &[GENERATORS],
    examples: &[
        Example {
            line: "cargo xtask build generated",
            says: "every generated file of the tree written again",
        },
        Example {
            line: "cargo xtask build generated vocabulary",
            says: "what Vale reads of the manual's terminology written again, alone",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "generated",
        "Write every generated file again by its generator, or those named",
    )
};

/// `validate generated`: every generated file compared with what its
/// generator writes, attached beneath `validate`.
pub static VALIDATE_GENERATED: Command = Command {
    description: "Runs what build generated runs, writing nothing: each generator compares its \
                  files, and each test that writes golden files runs without writing them, \
                  failing where a file differs.",
    operands: &[GENERATORS],
    examples: &[Example {
        line: "cargo xtask validate generated host-tools",
        says: "the page of the host's tools held to ci/tools.tsv",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "generated",
        "Compare every generated file with what its generator writes",
    )
};
