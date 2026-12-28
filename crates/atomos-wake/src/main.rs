// SPDX-License-Identifier: Apache-2.0

//! `atomos-wake`: the broker that wakes a suspended machine for a person's
//! alarm (decision 0138), started by systemd for its socket, which it is
//! handed as its standard input (`StandardInput=socket`).

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_wake::serving::{Broker, say};

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let listener = std::io::stdin().as_fd().try_clone_to_owned();
    let mut broker = match listener.and_then(Broker::of_the_machine) {
        Ok(broker) => broker,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!("systemd's socket is not there: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut systemd = atomos_journal::notify::Systemd::of_the_process();
    // It serves until its socket fails, which is said, and is a failure.
    broker
        .serve(&mut systemd, journal, None)
        .unwrap_or_else(|error| {
            say(
                journal,
                Priority::Error,
                format_args!("the broker could not wait for its socket: {}", said(&error)),
            );
        });
    std::process::ExitCode::FAILURE
}
