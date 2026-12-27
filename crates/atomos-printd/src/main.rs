// SPDX-License-Identifier: Apache-2.0

//! `atomos-printd`: the atomos print service (decision 0249), started by
//! systemd for its socket, which it is handed as its standard input
//! (`StandardInput=socket`), and ended once nobody asked for a minute and
//! no job is left.

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_printd::jobs::PATIENCE;
use atomos_printd::service::{LONGEST_DOCUMENT, Places, SPOOL_BUDGET, Service};
use atomos_printd::{directory, say, serving};
use atomos_user_database::Database;

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    if !words.is_empty() {
        say(
            journal,
            Priority::Error,
            format_args!(
                "it takes no argument but --version, and was given {}",
                words.join(" ")
            ),
        );
        return ExitCode::from(2);
    }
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
    // Its jobs' documents in its own state directory (`StateDirectory=`),
    // which systemd names.
    let Some(state) = std::env::var_os("STATE_DIRECTORY").map(PathBuf::from) else {
        say(
            journal,
            Priority::Error,
            "it keeps its jobs' documents in the state directory systemd names, and systemd named none (STATE_DIRECTORY)",
        );
        return ExitCode::FAILURE;
    };
    let spool = state.join("jobs");
    if let Err(error) = std::fs::create_dir_all(&spool) {
        say(
            journal,
            Priority::Error,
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
        atomos_printd_interface::SOCKET,
        &service,
        &Database::machine(),
        serving::IDLE,
    );
    ExitCode::from(serving::ended(&ended, journal, &mut systemd))
}
