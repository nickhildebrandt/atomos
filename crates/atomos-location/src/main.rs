// SPDX-License-Identifier: Apache-2.0

//! The atomos location service (decision 0201): where the machine is, for
//! the applications a person granted it, answered on the socket systemd
//! hands it ([`atomos_location::program`]), as the build told it
//! ([`atomos_location::settings::FILE`]).
//!
//! It takes no argument but `--version`; systemd starts it when its socket
//! is first called, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::os::unix::net::UnixListener;
use std::process::ExitCode;

use atomos_cryptography::tls::revocation::Checked;
use atomos_journal::Priority;
use atomos_journal::message::location::LOCATION_SERVICE_NOT_STARTED;
use atomos_location::program::{IDLE, Places, run};
use atomos_revocation::machine::Machine;

fn main() -> ExitCode {
    // What systemd first, on the process's one thread, before any
    // library runs (`take_inherited`).
    let inherited = atomos_syscall::io::take_inherited(&[]);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    if !arguments.is_empty() {
        atomos_journal::say(
            Priority::Error,
            &LOCATION_SERVICE_NOT_STARTED,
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
    // The machine's revocation source, made once: the program's loop
    // renews it, beside its socket and connections.
    let (machine, renewal) = match Machine::open_in_loop() {
        Ok(opened) => opened,
        Err(unopened) => {
            atomos_journal::say(
                Priority::Error,
                &LOCATION_SERVICE_NOT_STARTED,
                atomos_error::said(&unopened),
            );
            return ExitCode::from(1);
        }
    };
    ExitCode::from(run(
        listener,
        &Places::machine(),
        IDLE,
        (Checked::By(machine), Some(renewal)),
        journal,
    ))
}
