// SPDX-License-Identifier: GPL-2.0-only

//! atomos-aosh-help: writes the file of the atomos Shell's help from the
//! directory of its pages, run as `atomos-aosh-help <pages directory>
//! <output file>` ([`atomos_aosh_help::run`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[expect(
    clippy::print_stderr,
    reason = "a program of the Shell's build answers the build that runs it on standard error, why it wrote no file, never a person; a crate of the Shell links no atomos-output, which is Apache-2.0 alone (D-20261223-0532)"
)]
fn main() -> ExitCode {
    ExitCode::from(atomos_aosh_help::run(
        std::env::args_os().skip(1),
        &mut |line| eprintln!("{line}"),
    ))
}
