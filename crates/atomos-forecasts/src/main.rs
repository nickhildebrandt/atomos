// SPDX-License-Identifier: Apache-2.0

//! The weather forecasts of a desktop machine (decision 0206): MET Norway's,
//! answered on the socket systemd hands it ([`atomos_forecasts::program`]),
//! held in the cache directory systemd names.
//!
//! It takes no argument but `--version`; systemd starts it when its socket
//! is first called, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_forecasts::accounts::PASSWD;
use atomos_forecasts::journal::Journal;
use atomos_forecasts::program::{SERVING, handed, run};
use atomos_journal::Priority;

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
    let journal = Journal::new(atomos_journal::Process);
    if !arguments.is_empty() {
        journal.say(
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
            journal.say(
                Priority::Error,
                format!(
                    "what systemd handed it could not be taken: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    };
    let cache = std::env::var_os("CACHE_DIRECTORY").map(std::path::PathBuf::from);
    ExitCode::from(run(
        listener,
        (cache, std::path::Path::new(PASSWD)),
        SERVING,
        &journal,
    ))
}
