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
    let journal = Journal::new(std::io::stderr());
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
    // systemd's socket first, before the program opens any descriptor of
    // its own (`take_inherited`).
    let listener = handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    );
    let cache = std::env::var_os("CACHE_DIRECTORY").map(std::path::PathBuf::from);
    ExitCode::from(run(
        listener,
        (cache, std::path::Path::new(PASSWD)),
        SERVING,
        &journal,
    ))
}
