// SPDX-License-Identifier: Apache-2.0

//! The atomos RADIUS server (decision 0390): RADIUS/TLS 1.3 with RADIUS/1.1
//! on the stream sockets systemd hands it ([`atomos_radiusd::program`]),
//! under the certificate, key and authorities its credentials hold.
//!
//! It takes no argument but `--version`; systemd starts it when one of its
//! sockets is first connected to, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use atomos_journal::Priority;
use atomos_radiusd::answering::Refusing;
use atomos_radiusd::journal::{Journal, PROGRAM};
use atomos_radiusd::program::{FAILED, handed, run};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = Journal::new(PROGRAM, atomos_journal::Process);
    if !arguments.is_empty() {
        journal.say(
            Priority::Error,
            format!(
                "it takes no argument but --version, and was given {}",
                arguments.join(" ")
            ),
        );
        return ExitCode::from(FAILED);
    }
    // systemd's sockets first, before the program opens any descriptor of
    // its own (`take_inherited`).
    let listeners = handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    );
    ExitCode::from(run(
        listeners,
        atomos_secret::credential::directory().as_deref(),
        Arc::new(Refusing),
        &journal,
    ))
}
