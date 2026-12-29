// SPDX-License-Identifier: Apache-2.0

//! `atomos-watch`: the upstream watch over the checkout it is started in,
//! its state beneath the person's home it is handed -- `cargo xtask
//! schedule run upstream-watch`, started by the build program as a program
//! of its own (decision 0200). It reads an upstream's archive in memory,
//! its gzip through Debian's zlib; apart, the build program links no C
//! library but OpenSSL, and is built from Git, a C toolchain and rustup
//! alone (README, "Build from source"). Built where the watch runs, never
//! by a task that does not. Its fetches judge a server's chain by the
//! machine's revocation source, made here once (decision 0415 item 5),
//! what it tells said as the watch's own output (D-20270102-1014).

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_cryptography::tls::revocation::Checked;
use atomos_output::Output;
use atomos_revocation_reader::machine::Machine;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let output = Output::new(false);
    let told = output.clone();
    let checked = match Machine::open(move |event| told.note(&event.to_string())) {
        Ok(machine) => Checked::By(machine),
        Err(unopened) => {
            output.error(&atomos_error::said(&unopened));
            return ExitCode::FAILURE;
        }
    };
    atomos_watch::main(
        &arguments,
        Path::new("."),
        &atomos_ci::liveness::reading::Systemd::this(),
        jiff::Timestamp::now(),
        &output,
        &checked,
    )
}
