// SPDX-License-Identifier: Apache-2.0

//! `atomos-session-manager`: the atomos Desktop's session manager, a
//! service of the person's session (decision 0209, roadmap M22.94).
//!
//! It takes no word of its own ([`atomos_session_manager::command_line`])
//! and answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::ops::ControlFlow;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::session_manager::SESSION_MANAGER_ENDED;
use atomos_journal::notify::{Supervisor as _, Systemd, last_words};
use atomos_session_manager::command_line::COMMAND_LINE;
use atomos_session_manager::program::{Error, Places, Service};

atomos_error::error! {
    /// Why the service ended: it ends no other way.
    #[derive(Debug)]
    enum Ended {
        /// It could not start.
        #[error("the service could not start")]
        Start(#[source] Error),
        /// It served until this failed.
        #[error("the service ends")]
        Serving(#[source] Error),
    }
}

fn main() -> std::process::ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return std::process::ExitCode::from(status);
    }
    let Err(ended) = served(&mut atomos_journal::Process);
    // Its last words, after systemd is told it stops: they go by its
    // stream and keep its unit, though it ends at once (decision 0256 §1).
    last_words(&mut Systemd::of_the_process(), || {
        atomos_journal::say(Priority::Error, &SESSION_MANAGER_ENDED, said(&ended));
    });
    std::process::ExitCode::FAILURE
}

/// The service started and served, saying what it does to `journal`,
/// until it ends.
fn served(journal: &mut dyn atomos_journal::Journal) -> Result<Infallible, Ended> {
    let mut service = Places::of(atomos_syscall::process::getuid().as_raw(), |name| {
        std::env::var_os(name)
    })
    .and_then(|places| Service::start(&places, journal))
    .map_err(Ended::Start)?;
    // Ready once its name is held: the session's unit starts after it, so
    // that GTK finds the name as each app starts up.
    let mut systemd = Systemd::of_the_process();
    systemd.tell("READY=1");
    loop {
        service
            .serve_once(journal, &mut systemd)
            .map_err(Ended::Serving)?;
    }
}
