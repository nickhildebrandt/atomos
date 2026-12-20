// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager: the one writer of the machine's links, their
//! addresses, routes and rules, driving the kernel towards the network
//! plan the image holds ([`atomos_network_manager::program::PLAN`]).
//!
//! It takes no argument but `--version`; systemd starts it, and what it
//! says goes to the journal.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::notify::Systemd;
use atomos_network_manager::program::{Places, say, serve};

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
    ExitCode::from(serve(
        Places::machine(),
        &mut Systemd::of_the_process(),
        journal,
        None,
    ))
}
