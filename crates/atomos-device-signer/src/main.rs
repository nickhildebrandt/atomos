// SPDX-License-Identifier: Apache-2.0

//! `atomos-device-signer`: started by systemd for its socket, which it is
//! handed as its standard input (`StandardInput=socket`), it answers until
//! no connection came for a while, then ends.

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

use atomos_device_signer::operations::Machine;
use atomos_device_signer::serving::{self, IDLE, Signer};
use atomos_error::said;
use atomos_journal::Priority;

/// A line to the journal, its priority first, as systemd reads standard
/// error.
fn say(priority: Priority, text: impl std::fmt::Display) {
    eprintln!("<{}>atomos-device-signer: {text}", priority.level());
}

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return std::process::ExitCode::SUCCESS;
    }
    let admissions = match serving::admissions(Path::new(atomos_signer::admission::ADMISSIONS)) {
        Ok(admissions) => admissions,
        Err(error) => {
            say(
                Priority::Error,
                format_args!("its admissions could not be read: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let listener = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(listener) => std::os::unix::net::UnixListener::from(listener),
        Err(error) => {
            say(
                Priority::Error,
                format_args!("systemd's socket is not there: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let signer = Signer::new(
        listener,
        admissions,
        PathBuf::from("/proc"),
        Machine::this(),
    );
    match signer.serve(IDLE, &mut |served| say(served.priority, served.line)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            say(
                Priority::Error,
                format_args!("its socket could not be waited on: {}", said(&error)),
            );
            std::process::ExitCode::FAILURE
        }
    }
}
