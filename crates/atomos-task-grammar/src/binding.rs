// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask build binding`: the generated bindings to C
//! libraries, declared for the tree; the driver runs them
//! (`atomos_ci::binding`).

use atomos_arguments::{Argument, Arity, Command, Example, Kind, Operand};

use crate::grammar::TASK_EXITS;

/// `build binding`: the bindings named, or every one, written again;
/// attached beneath `build`.
pub static BUILD_BINDING: Command = Command {
    description: "Writes each binding named, or every binding of the generator's table, from \
                  its crate's bindings.h and bindings.list over the headers its source holds -- \
                  a component's of the project's sysroot, laid first where it is not its pins, \
                  or an installed package's -- in place.",
    operands: &[Operand::new(
        Argument::new("CRATE", Kind::Choice(&CRATES)),
        Arity::Any,
        "a crate whose binding is written; every binding where none is named",
    )],
    examples: &[Example {
        line: "cargo xtask build binding atomos-pam",
        says: "Linux-PAM's binding written again from its headers",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "binding",
        "Write the bindings to C libraries again from their headers",
    )
};

/// The crates whose bindings are generated, by their names, in the order
/// of the driver's `BINDINGS`, which a test of its holds.
pub const CRATES: [&[&str]; 8] = [
    &["atomos-openssl"],
    &["atomos-pam"],
    &["atomos-zfs"],
    &["atomos-tss2"],
    &["atomos-libpq"],
    &["atomos-syscall"],
    &["atomos-zlib"],
    &["atomos-bzip2"],
];
