// SPDX-License-Identifier: Apache-2.0

//! The node's listener of the instance channel (decision 0374): the vsock
//! socket systemd hands it, each instance's requests asked of the issuer
//! over its Varlink interface at [`atomos_instance_channel::issuer::SOCKET`]
//! ([`atomos_instance_listener::program`]).
//!
//! It takes no argument but `--version`; systemd starts it with its socket,
//! and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_instance_listener::program::{Journal, handed, run};
use atomos_journal::Priority;
use atomos_journal::message::instance_listener::INSTANCE_LISTENER_MISUSED;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = Journal::new(atomos_journal::Process);
    if !arguments.is_empty() {
        journal.say(
            Priority::Error,
            &INSTANCE_LISTENER_MISUSED,
            format!(
                "it takes no argument but --version, and was given {}",
                arguments.join(" ")
            ),
        );
        return ExitCode::from(2);
    }
    // systemd's socket first, before the program opens any descriptor of
    // its own (`take_inherited`).
    let listener = handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    );
    ExitCode::from(run(
        listener,
        Path::new(atomos_instance_channel::issuer::SOCKET),
        &journal,
    ))
}
