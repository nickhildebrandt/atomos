// SPDX-License-Identifier: Apache-2.0

//! `atomos-scand`: the atomos scan service (decision 0224), started by
//! systemd for its socket, which it is handed as its standard input
//! (`StandardInput=socket`), and ended once nobody asked for a minute.

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_scand::keys;
use atomos_scand::service::{Network, Service};
use atomos_scand::serving::{self, IDLE, say};
use atomos_scand::usb::{Announcements, Machine};

#[expect(
    clippy::disallowed_methods,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its journal lines -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    let journal = &mut std::io::stderr();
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
    let service = Arc::new(
        Service::new(
            Network::multicast(),
            keys::Store::at(Path::new(keys::FILE)),
            Box::new(std::io::stderr()),
        )
        .with_usb(Machine::own()),
    );
    // The machine's USB followed while the service runs (SC-1).
    let _following = serving::followed(&service, Announcements::open());
    let mut systemd = Systemd::of_the_process();
    systemd.tell("READY=1");
    let ended = serving::serve(&listener, &service, IDLE);
    ExitCode::from(serving::ended(&ended, journal, &mut systemd))
}
