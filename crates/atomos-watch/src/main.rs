// SPDX-License-Identifier: Apache-2.0

//! `atomos-watch`: the upstream watch over the checkout it is started in,
//! its state beneath the person's home it is handed -- `cargo xtask
//! schedule run upstream-watch`, started by the build program as a program
//! of its own (decision 0200). It reads an upstream's archive in memory,
//! its gzip through Debian's zlib; apart, the build program links no C
//! library but OpenSSL, and is built from Git, a C toolchain and rustup
//! alone (README, "Build from source"). Built where the watch runs, never
//! by a task that does not.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_output::Output;

#[expect(
    clippy::disallowed_methods,
    reason = "the program's entry makes the process's one display (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    atomos_watch::main(
        &arguments,
        Path::new("."),
        &atomos_ci::liveness::reading::Systemd::this(),
        jiff::Timestamp::now(),
        &Output::new(false),
    )
}
