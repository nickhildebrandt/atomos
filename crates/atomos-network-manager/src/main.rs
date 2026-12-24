// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager: the one writer of the machine's links, their
//! addresses, routes and rules, driving the kernel towards the network
//! plan the image holds ([`atomos_network_manager::program::PLAN`]).
//!
//! It takes no argument but `--version`; systemd starts it, and what it
//! says goes to the journal.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::notify::{Systemd, inherited};
use atomos_network_manager::program::{Places, say, serve};
use atomos_network_manager::snapshot::Store;

#[expect(
    clippy::disallowed_methods,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its journal lines -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&arguments) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    let journal = &mut std::io::stderr();
    if !arguments.is_empty() {
        say(
            journal,
            Priority::Error,
            format!(
                "it takes no argument but --version, and was given {}",
                arguments.join(" ")
            ),
        );
        return ExitCode::from(2);
    }
    // systemd's descriptors first, before the program opens any of its own
    // (`take_inherited`): the model a restart kept.
    let handed = inherited(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_FDNAMES").ok().as_deref(),
        std::process::id(),
    )
    // Not taken, what systemd holds is not known ([`Store::at`]).
    .ok();
    let names: Option<Vec<String>> = handed
        .as_ref()
        .map(|handed| handed.iter().map(|(name, _)| name.clone()).collect());
    ExitCode::from(serve(
        Places::machine(),
        (
            &mut Systemd::of_the_process(),
            &mut Store::at(std::env::var("NOTIFY_SOCKET").ok(), names.as_deref()),
        ),
        handed.unwrap_or_default(),
        journal,
        None,
    ))
}
