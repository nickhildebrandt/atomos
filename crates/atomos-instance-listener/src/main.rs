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

use atomos_instance_listener::program::{STOP_ON, handed, run};
use atomos_journal::message::instance_listener::INSTANCE_LISTENER_MISUSED;
use atomos_journal::notify::Systemd;
use atomos_journal::{Journal, Priority};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let mut journal: Box<dyn Journal> = Box::new(atomos_journal::Process);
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
    let listener = handed();
    ExitCode::from(run(
        listener,
        Path::new(atomos_instance_channel::issuer::SOCKET),
        &STOP_ON,
        journal,
        &mut Systemd::of_the_process(),
    ))
}
