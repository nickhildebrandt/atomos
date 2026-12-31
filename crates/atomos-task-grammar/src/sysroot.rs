// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask validate sysroot`: whether the sysroot is
//! its pins, declared for the tree; the driver runs them
//! (`atomos_ci::sysroot`).

use atomos_arguments::Command;

use crate::grammar::TASK_EXITS;

/// `validate sysroot`: whether the sysroot is its pins, laying nothing;
/// attached beneath `validate`.
pub static VALIDATE_SYSROOT: Command = Command {
    description: "Says whether the sysroot the workspace's programs link against is every \
                  component's pin, by atomos-sysroot-check, a program that links the sysroot's \
                  own crate alone, and lays nothing: cargo xtask build sysroot lays it.",
    exits: TASK_EXITS,
    ..Command::named("sysroot", "Say whether the sysroot is its pins")
};
