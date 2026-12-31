// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask` that link the product -- the manual, the
//! desktop's tree, the website, the oracles' packages, the Wayland
//! protocols' code, the pinned corpora the tests read, the PDF engine's
//! corpus and its fuzz target's seeds, the Grundschutz++ catalogue's pin, a
//! release of Rust's verified, and the generated files only the product's
//! generators write -- declared in the one tree of `cargo xtask`
//! ([`atomos_task_grammar::manual`]), and run by `atomos-manual-build`,
//! which links the product the driver does not (decisions 0070, 0200).
//!
//! The driver reads the command line by the tree, then hands the same words
//! to `atomos-manual-build` ([`handed`]), which reads them by the same tree
//! again: one declaration, so that the help, the surface and both readings
//! are written from it, and neither program can take a word the other
//! refuses.

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use atomos_output::Output;

use crate::process::Program;

/// `cargo xtask <words>`, a command declared here, handed to
/// `atomos-manual-build` in the product's own debug profile, beside the
/// crates it links: the same words, which it reads by the same tree. What
/// it exits with, or 1 where it could not be started.
pub fn handed(words: &[OsString], output: &Output) -> ExitCode {
    ran(&crate::sysroot::handed(Path::new("."), words), output)
}

/// `program` run in place, its exit status the command's, or 1 where it
/// could not be started.
pub fn ran(program: &Program, output: &Output) -> ExitCode {
    match program.run_in_place() {
        Ok(exit) => ExitCode::from(u8::try_from(exit.status()).unwrap_or(1)),
        Err(error) => super::failed(output, &atomos_error::said(&error)),
    }
}
