// SPDX-License-Identifier: Apache-2.0

//! `atomos-wake`: the broker that wakes a suspended machine for a person's
//! alarm (decision 0138), started by systemd for its socket, which it is
//! handed as its standard input (`StandardInput=socket`).
//!
//! It takes no word of its own ([`atomos_wake::command_line`]) and answers
//! `--help` and `--version`; what it says goes to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_wake::command_line::COMMAND_LINE;
use atomos_wake::serving::{Broker, say};

fn main() -> std::process::ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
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
