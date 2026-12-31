// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask build features` and `validate features`:
//! what cargo resolves in each build root, declared for the tree; the
//! driver runs them (`atomos_ci::features`).

use atomos_arguments::{Argument, Command, Example, Flag, Kind};

use crate::grammar::TASK_EXITS;

/// `--workspace`: the workspace whose resolution is meant.
pub static WORKSPACE: Flag = Flag::long(
    "workspace",
    "the workspace at DIRECTORY, not the repository the working directory is in",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `build features`: both files written, attached beneath `build`.
pub static BUILD_FEATURES: Command = Command {
    description: "Asks cargo what each build root of the workspace turns on in each crate it \
                  builds -- the workspace, the workspace with its tests' dependencies, the \
                  release's one invocation and each program whose build works out a cache \
                  epoch -- and writes it, with the hash of what cargo resolves from, where \
                  atomos-epoch reads it; and writes the release set beside it.",
    flags: &[&WORKSPACE],
    examples: &[Example {
        line: "cargo xtask build features",
        says: "both files written for the repository the working directory is in",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "features",
        "Write the features each build root turns on, and the release set",
    )
};

/// `validate features`: the release set held to what the driver derives,
/// attached beneath `validate`.
pub static VALIDATE_FEATURES: Command = Command {
    description: "Writes nothing, and fails where the release set is not what the driver \
                  derives from the table of programs, byte for byte, naming the first lines \
                  that differ: the deps stage's check. The resolved features beside it are \
                  validate derived's.",
    flags: &[&WORKSPACE],
    examples: &[Example {
        line: "cargo xtask validate features",
        says: "the release set held to the table of programs now",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "features",
        "Hold the release set to what the driver derives",
    )
};
