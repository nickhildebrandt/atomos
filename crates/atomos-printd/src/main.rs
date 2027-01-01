// SPDX-License-Identifier: Apache-2.0

//! `atomos-printd`: the atomos print service (decision 0249), started by
//! systemd for its socket, which it is handed as its standard input
//! (`StandardInput=socket`), and ended once nobody asked for a minute and
//! no job is left.
//!
//! It takes no word of its own ([`atomos_printd::command_line`]) and
//! answers `--help` and `--version`; what it says goes to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use atomos_journal::Priority;
use atomos_journal::message::printd::PRINT_SERVICE_NOT_STARTED;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_printd::command_line::COMMAND_LINE;
use atomos_printd::jobs::PATIENCE;
use atomos_printd::service::{LONGEST_DOCUMENT, Places, SPOOL_BUDGET, Service};
use atomos_printd::{directory, serving};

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
    let socket = std::io::stdin().as_fd().try_clone_to_owned();
    let listener = match socket.and_then(serving::listener) {
        Ok(listener) => listener,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &PRINT_SERVICE_NOT_STARTED,
                format_args!(
                    "systemd's socket is not there: {}",
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::FAILURE;
        }
    };
    // Its jobs' documents in its own state directory (`StateDirectory=`),
    // which systemd names.
    let Some(state) = std::env::var_os("STATE_DIRECTORY").map(PathBuf::from) else {
        atomos_journal::say(
            Priority::Error,
            &PRINT_SERVICE_NOT_STARTED,
            "systemd named no state directory (STATE_DIRECTORY) to keep its jobs' documents in",
        );
        return ExitCode::FAILURE;
    };
    let spool = state.join("jobs");
    if let Err(error) = std::fs::create_dir_all(&spool) {
        atomos_journal::say(
            Priority::Error,
            &PRINT_SERVICE_NOT_STARTED,
            format_args!(
                "{} could not be made: {}",
                spool.display(),
                atomos_error::said(&error)
            ),
        );
        return ExitCode::FAILURE;
    }
    let service = Arc::new(Service::new(
        // The local networks' addresses alone, never this machine's own
        // (roadmap M12.75): where its printers may be reached.
        Box::new(atomos_mdns::admission::admits),
        Places {
            printers: PathBuf::from(directory::PRINTERS),
            rights: PathBuf::from(directory::RIGHTS),
            spool,
            longest: LONGEST_DOCUMENT,
            budget: SPOOL_BUDGET,
        },
        PATIENCE,
        Box::new(atomos_journal::Process),
    ));
    let mut systemd = Systemd::of_the_process();
    systemd.tell("READY=1");
    let ended = serving::serve(
        &listener,
        serving::SOCKET,
        &service,
        Path::new(atomos_peer::accounts::PASSWD),
        serving::IDLE,
    );
    ExitCode::from(serving::ended(
        &ended,
        &mut atomos_journal::Process,
        &mut systemd,
    ))
}
