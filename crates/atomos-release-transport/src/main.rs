// SPDX-License-Identifier: Apache-2.0

//! `atomos-release-transport`, run by `atomos-release-fetch.service` and
//! `atomos-release-return.service` on the signer's host as the transport's
//! account ([`atomos_release_transport::command`]).
//!
//! Exit: 0 fetched, returned, or nothing to do (said on standard error, a
//! line the journal reads); 1 failed, and why; 3 a usage error.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::SystemTime;

use atomos_release_transport::command::{self, Carry};

/// What it ends with where its words are not one of its commands.
const USAGE: u8 = 3;

/// A line to the journal, as systemd reads standard error.
#[expect(
    clippy::print_stderr,
    reason = "a line for the journal, which systemd reads from the program's standard error (CONTRIBUTING.md §6b)"
)]
fn say(text: impl std::fmt::Display) {
    eprintln!("atomos-release-transport: {text}");
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    // Which atomos made it, its one argument `--version` (decision 0068).
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let Carry {
        returns,
        builder,
        exchange,
    } = match command::read(&words) {
        Ok(carry) => carry,
        Err(misused) => {
            say(misused);
            return ExitCode::from(USAGE);
        }
    };
    match command::carried(&builder, returns, &exchange, SystemTime::now()) {
        Ok(said) => {
            say(said);
            ExitCode::SUCCESS
        }
        Err(error) => {
            say(atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}
