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

use atomos_journal::Priority;
use atomos_secret_service::command_line::COMMAND_LINE;
use atomos_secret_service::program::{Places, say, serve};

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(&mut atomos_journal::Process, Priority::Error),
    ) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    match Places::of_the_session(&|name| std::env::var(name).ok()) {
        Ok(places) => ExitCode::from(serve(&places, Path::new("/proc"), journal)),
        Err(error) => {
            say(journal, Priority::Error, error);
            ExitCode::from(1)
        }
    }
}
