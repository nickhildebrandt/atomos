// SPDX-License-Identifier: Apache-2.0

//! The weather forecasts of the atomos Desktop's Weather app (decision
//! 0206): MET Norway's, answered on the socket systemd hands it
//! ([`atomos_forecasts::program`]), held in the cache directory systemd names.
//!
//! It takes no word of its own ([`atomos_forecasts::command_line`]) and
//! answers `--help` and `--version`; systemd starts it when its socket is
//! first called, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_forecasts::accounts::PASSWD;
use atomos_forecasts::command_line::COMMAND_LINE;
use atomos_forecasts::journal::Journal;
use atomos_forecasts::program::{SERVING, handed, run};

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        return ExitCode::from(status);
    }
    let journal = Journal::new(atomos_journal::Process);
    // systemd's socket first, before the program opens any descriptor of
    // its own (`take_inherited`).
    let listener = handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    );
    let cache = std::env::var_os("CACHE_DIRECTORY").map(std::path::PathBuf::from);
    ExitCode::from(run(
        listener,
        (cache, std::path::Path::new(PASSWD)),
        SERVING,
        &journal,
    ))
}
