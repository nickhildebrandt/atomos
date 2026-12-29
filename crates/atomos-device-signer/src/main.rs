// SPDX-License-Identifier: Apache-2.0

//! `atomos-device-signer`: started by systemd for its socket, which it is
//! handed as its standard input (`StandardInput=socket`), it answers until
//! no connection came for a while, then ends.

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::path::Path;

use atomos_device_signer::operations::Machine;
use atomos_device_signer::program;
use atomos_device_signer::serving::IDLE;

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    // Standard error as text, as systemd reads it into the journal: the
    // signer ends right after its last line, which a datagram would lose
    // its unit with (decision 0256 as amended 2026-12-26).
    let _ = atomos_journal::keep_the_stream();
    std::process::ExitCode::from(program::run(
        Path::new(atomos_signer::admission::ADMISSIONS),
        std::io::stdin().as_fd().try_clone_to_owned(),
        Machine::this(),
        IDLE,
        // The process's journal, on the stream kept above: each line of the
        // source under its own share (decision 0256 §3, amended 2026-12-28).
        &mut atomos_journal::Process,
    ))
}
