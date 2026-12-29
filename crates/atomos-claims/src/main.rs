// SPDX-License-Identifier: Apache-2.0

//! `atomos-claims`: the claims a run's machine tests judged, read back from
//! their records -- `cargo xtask __claims`, started by the build program as a
//! program of its own (decision 0200). The records keep each test daemon's
//! transcript gzip-compressed, read by the workspace's one decoder through
//! Debian's zlib; apart, the build program links no C library but OpenSSL,
//! and is built from Git, a C toolchain and rustup alone (README, "Build
//! from source"). Built where a run's records are read, never by a task
//! that reads none.

#![forbid(unsafe_code)]

mod claims;

use std::process::ExitCode;

use atomos_output::Output;

#[expect(
    clippy::disallowed_methods,
    reason = "the program's entry makes the process's one display (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    claims::main(&arguments, &Output::new(false))
}
