// SPDX-License-Identifier: Apache-2.0

//! atomos's power service: the power profile written to the machine's
//! hardware at its start and kept as people choose, programs hold and the
//! battery runs low ([`atomos_power::program`]).
//!
//! It takes no argument but `--version`; systemd starts it, and what it
//! says goes to the journal.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::notify::Systemd;
use atomos_power::program::{Kernel, Pace, Places, say, serve};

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
    ExitCode::from(serve(
        &Places::machine(),
        &mut Systemd::of_the_process(),
        Kernel::open(),
        journal,
        Pace::MACHINE,
    ))
}
