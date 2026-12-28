// SPDX-License-Identifier: Apache-2.0

//! The atomos location service (decision 0201): where the machine is, for
//! the applications a person granted it, answered on the socket systemd
//! hands it ([`atomos_location::program`]), as the build told it
//! ([`atomos_location::settings::FILE`]).
//!
//! It takes no word of its own ([`atomos_location::command_line`]) and
//! answers `--help` and `--version`; systemd starts it when its socket is
//! first called, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_location::command_line::COMMAND_LINE;
use atomos_location::program::{IDLE, Places, handed, run};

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
    let journal = &mut atomos_journal::Process;
    // systemd's socket first, before the program opens any descriptor of
    // its own (`take_inherited`).
    let listener = handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    );
    ExitCode::from(run(listener, &Places::machine(), IDLE, journal))
}
