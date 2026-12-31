// SPDX-License-Identifier: Apache-2.0

//! A person's own Secret Service: the person's secrets served on the
//! session bus and the provider's socket ([`atomos_secret_service::program`]).
//!
//! It takes no word of its own ([`atomos_secret_service::command_line`])
//! and answers `--help` and `--version`; the person's service manager
//! starts it, for the bus name `org.freedesktop.secrets` or with the
//! graphical session, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::Path;
use std::process::ExitCode;

use atomos_journal::message::secret_service::SECRET_SERVICE_NOT_STARTED;
use atomos_journal::notify::Systemd;
use atomos_journal::{Journal, Priority};
use atomos_secret_service::command_line::COMMAND_LINE;
use atomos_secret_service::program::{Places, serve};
use atomos_syscall_process::process::Signal;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(&mut atomos_journal::Process, Priority::Error),
    ) {
        return ExitCode::from(status);
    }
    let journal: &mut dyn Journal = &mut atomos_journal::Process;
    match Places::of_the_session(&|name| std::env::var_os(name)) {
        // systemd's word to stop, as the person's service manager sends it
        // at the session's end: no terminal starts it.
        Ok(places) => ExitCode::from(serve(
            &places,
            Path::new("/proc"),
            &mut Systemd::of_the_process(),
            journal,
            &[Signal::TERM],
        )),
        Err(error) => {
            journal.say(
                Priority::Error,
                &SECRET_SERVICE_NOT_STARTED,
                atomos_error::said(&error),
            );
            ExitCode::from(1)
        }
    }
}
