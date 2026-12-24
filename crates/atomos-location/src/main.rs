// SPDX-License-Identifier: Apache-2.0

//! The atomos location service (decision 0201): where the machine is, for
//! the applications a person granted it, answered on the socket systemd
//! hands it ([`atomos_location::program`]), as the build told it
//! ([`atomos_location::settings::FILE`]).
//!
//! It takes no argument but `--version`; systemd starts it when its socket
//! is first called, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_location::program::{IDLE, Places, handed, run, say};

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    // What systemd handed, first, on the process's one thread, before any
    // library runs (`take_inherited`).
    let inherited = atomos_syscall::io::take_inherited(&[]);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&arguments) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    let journal = &mut atomos_journal::Process;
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
    let listener = match inherited {
        Ok(mut inherited) => handed(inherited.listening()),
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "what systemd handed it could not be taken: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    };
    ExitCode::from(run(listener, &Places::machine(), IDLE, journal))
}
