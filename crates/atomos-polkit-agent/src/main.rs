// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The polkit authentication agent of a person's session: see the library.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // What GTK and the libraries under it say, in the program's journal
    // (decision 0256).
    atomos_desktop_kit::journal::library::install(atomos_journal::Process);
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    atomos_polkit_agent::program::run()
}
