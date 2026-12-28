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
use atomos_journal::Priority;

/// A line to the journal at `priority`: the one place the program writes
/// one (§5d rule 27), through the journal's facade, on the stream the
/// program keeps -- it ends once no connection came for a while, and a
/// stream keeps its unit where a datagram sent as it ends would not.
#[track_caller]
fn say(priority: Priority, text: impl std::fmt::Display) {
    atomos_journal::say(priority, &format!("atomos-device-signer: {text}"));
}

fn main() -> std::process::ExitCode {
    atomos_journal::keep_the_stream();
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    std::process::ExitCode::from(program::run(
        Path::new(atomos_signer::admission::ADMISSIONS),
        std::io::stdin().as_fd().try_clone_to_owned(),
        Machine::this(),
        IDLE,
        &mut |priority, line| say(priority, line),
    ))
}
