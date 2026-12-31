// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask compositor verify`: the compositor started
//! headless on the machine under test, declared for the tree; the driver
//! runs them (`atomos_ci::hardware::headless`).

use atomos_arguments::{Command, Relation};

use super::{EXITS, HOST, KNOWN_HOSTS, TREND};

/// `compositor verify`: the compositor started headless on the machine
/// under test, held to the render node it names.
pub static VERIFY: Command = Command {
    description: "The compositor is started headless on the machine, a unit of root's until it \
                  serves: held where it names the GPU's render node it draws on and serves \
                  DMA-BUF buffers at version 5 on that node; then stopped, and its record kept \
                  in the trend.",
    flags: &[&HOST, &KNOWN_HOSTS, &TREND],
    relations: &[Relation::AtLeastOne(&[&HOST])],
    exits: EXITS,
    ..Command::named(
        "verify",
        "Hold the headless compositor to the render node it draws on",
    )
};

/// The noun `compositor`.
pub static NOUN: Command = Command {
    commands: &[&VERIFY],
    ..Command::named(
        "compositor",
        "The compositor of a machine under test, started headless",
    )
};
