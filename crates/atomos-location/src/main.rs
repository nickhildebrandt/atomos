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
use std::os::unix::net::UnixListener;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::location::LOCATION_SERVICE_NOT_STARTED;
use atomos_location::command_line::COMMAND_LINE;
use atomos_location::program::{IDLE, Places, run};

fn main() -> ExitCode {
    // What systemd first, on the process's one thread, before any
    // library runs (`take_inherited`).
    let inherited = atomos_syscall::io::take_inherited(&[]);
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let listener = match inherited {
        Ok(mut inherited) => inherited.one_listening().map(UnixListener::from),
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &LOCATION_SERVICE_NOT_STARTED,
                format_args!(
                    "what systemd handed it could not be taken: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    };
    ExitCode::from(run(listener, &Places::machine(), IDLE, journal))
}
