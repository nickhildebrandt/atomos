// SPDX-License-Identifier: Apache-2.0

//! `atomos-scand`: the atomos scan service (decision 0224), started by
//! systemd for its socket, which it is handed as its standard input
//! (`StandardInput=socket`), and ended once nobody asked for a minute.
//!
//! It takes no word of its own ([`atomos_scand::command_line`]) and
//! answers `--help` and `--version`; what it says goes to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_scand::command_line::COMMAND_LINE;
use atomos_scand::keys;
use atomos_scand::service::{Network, Service};
use atomos_scand::serving::{self, IDLE, say};
use atomos_scand::usb::{Announcements, Machine};

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(&mut atomos_journal::Process, Priority::Error),
    ) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let socket = std::io::stdin().as_fd().try_clone_to_owned();
    let listener = match socket.and_then(serving::listener) {
        Ok(listener) => listener,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "systemd's socket is not there: {}",
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::FAILURE;
        }
    };
    let service = Arc::new(
        Service::new(
            Network::multicast(),
            keys::Store::at(Path::new(keys::FILE)),
            Box::new(atomos_journal::Process),
        )
        .with_usb(Machine::own()),
    );
    // The machine's USB followed while the service runs (SC-1).
    let _following = serving::followed(&service, Announcements::open());
    let mut systemd = Systemd::of_the_process();
    systemd.tell("READY=1");
    let ended = serving::serve(&listener, &service, IDLE, &mut systemd);
    ExitCode::from(serving::ended(&ended, journal, &mut systemd))
}
