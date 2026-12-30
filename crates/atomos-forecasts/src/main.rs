// SPDX-License-Identifier: Apache-2.0

//! The weather forecasts of the atomos Desktop's Weather app (decision
//! 0206): MET Norway's, answered on the socket systemd hands it
//! as its standard input ([`atomos_forecasts::program`]), held in the
//! state directory systemd names.
//!
//! It takes no argument but `--version`; systemd starts it when its socket
//! is first called and every hour by its timer, and what it says goes to
//! the journal.

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::process::ExitCode;

use atomos_forecasts::accounts::PASSWD;
use atomos_forecasts::program::{SERVING, listener, run};
use atomos_forecasts::service::Journal;
use atomos_journal::Priority;
use atomos_journal::message::forecasts::FORECASTS_SERVICE_NOT_STARTED;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = Journal::new(atomos_journal::Process);
    if !arguments.is_empty() {
        journal.lock().say(
            Priority::Error,
            &FORECASTS_SERVICE_NOT_STARTED,
            format_args!(
                "it takes no argument but --version, and was given {}",
                arguments.join(" ")
            ),
        );
        return ExitCode::from(2);
    }
    // The socket systemd listens on for it, handed as its standard input.
    let handed = std::io::stdin().as_fd().try_clone_to_owned();
    let listener = match handed.and_then(listener) {
        Ok(listener) => listener,
        Err(error) => {
            journal.lock().say(
                Priority::Error,
                &FORECASTS_SERVICE_NOT_STARTED,
                format_args!(
                    "it is started by its socket alone, handed as its standard input, and that is \
                     no socket of its: {}",
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::from(1);
        }
    };
    let cache = std::env::var_os("STATE_DIRECTORY").map(std::path::PathBuf::from);
    ExitCode::from(run(
        &listener,
        (cache, std::path::Path::new(PASSWD)),
        SERVING,
        &journal,
    ))
}
