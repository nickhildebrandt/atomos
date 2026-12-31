// SPDX-License-Identifier: Apache-2.0

//! A person's own Secret Service: the person's secrets served on the
//! session bus and the provider's socket ([`atomos_secret_service::program`]).
//!
//! It takes no argument but `--version`; the person's service manager
//! starts it, for the bus name `org.freedesktop.secrets` or with the
//! graphical session, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::message::secret_service::{
    SECRET_SERVICE_ARGUMENTS_REFUSED, SECRET_SERVICE_NOT_STARTED,
};
use atomos_journal::notify::Systemd;
use atomos_journal::{Journal, Priority};
use atomos_secret_service::program::{Places, serve};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal: &mut dyn Journal = &mut atomos_journal::Process;
    if !arguments.is_empty() {
        journal.say(
            Priority::Error,
            &SECRET_SERVICE_ARGUMENTS_REFUSED,
            format!(
                "it takes no argument but --version, and was given {}",
                arguments.join(" ")
            ),
        );
        return ExitCode::from(2);
    }
    match Places::of_the_session(&|name| std::env::var_os(name)) {
        Ok(places) => ExitCode::from(serve(
            &places,
            Path::new("/proc"),
            &mut Systemd::of_the_process(),
            journal,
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
