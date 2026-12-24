// SPDX-License-Identifier: Apache-2.0

//! The weather forecasts of the atomos Desktop's Weather app (decision
//! 0206): MET Norway's, answered on the socket systemd hands it
//! ([`atomos_forecasts::program`]), held in the cache directory systemd names.
//!
//! It takes no argument but `--version`; systemd starts it when its socket
//! is first called, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::os::unix::net::UnixListener;
use std::process::ExitCode;

use atomos_forecasts::accounts::PASSWD;
use atomos_forecasts::program::{SERVING, run};
use atomos_forecasts::service::Journal;
use atomos_journal::Priority;
use atomos_journal::message::forecasts::FORECASTS_SERVICE_NOT_STARTED;

fn main() -> ExitCode {
    // What systemd first, on the process's one thread, before any
    // library runs (`take_inherited`).
    let inherited = atomos_syscall::io::take_inherited(&[]);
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
    let listener = match inherited {
        Ok(mut inherited) => inherited.one_listening().map(UnixListener::from),
        Err(error) => {
            journal.lock().say(
                Priority::Error,
                &FORECASTS_SERVICE_NOT_STARTED,
                format_args!(
                    "what systemd handed it could not be taken: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    };
    let cache = std::env::var_os("CACHE_DIRECTORY").map(std::path::PathBuf::from);
    ExitCode::from(run(
        listener,
        (cache, std::path::Path::new(PASSWD)),
        SERVING,
        &journal,
    ))
}
