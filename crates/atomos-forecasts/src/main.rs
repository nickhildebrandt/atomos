// SPDX-License-Identifier: Apache-2.0

//! The weather forecasts of the atomos Desktop's Weather app (decision
//! 0206): MET Norway's, answered on the socket systemd hands it
//! as its standard input ([`atomos_forecasts::program`]), held in the
//! state directory systemd names.
//!
//! It takes no word of its own ([`atomos_forecasts::command_line`]) and
//! answers `--help` and `--version`; systemd starts it when its socket is
//! first called and every hour by its timer, and what it says goes to the
//! journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::process::ExitCode;

use atomos_cryptography::tls::revocation::Checked;
use atomos_forecasts::accounts::PASSWD;
use atomos_forecasts::command_line::COMMAND_LINE;
use atomos_forecasts::program::{SERVING, listener, run};
use atomos_forecasts::service::Journal;
use atomos_journal::Priority;
use atomos_journal::message::forecasts::FORECASTS_SERVICE_NOT_STARTED;
use atomos_revocation::machine::Machine;

fn main() -> ExitCode {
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
    let journal = Journal::new(atomos_journal::Process);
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
    // The machine's revocation source, made once and renewed on a thread
    // of its own: the program's one poll(2) waits on its socket alone,
    // inside the accepting loop every server of atomos shares, and each
    // connection is answered on a thread of its own.
    let machine = match Machine::open() {
        Ok(machine) => machine,
        Err(unopened) => {
            journal.lock().say(
                Priority::Error,
                &FORECASTS_SERVICE_NOT_STARTED,
                atomos_error::said(&unopened),
            );
            return ExitCode::from(1);
        }
    };
    ExitCode::from(run(
        &listener,
        (cache, std::path::Path::new(PASSWD)),
        SERVING,
        Checked::By(machine),
        &journal,
    ))
}
