// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The polkit authentication agent of a person's session: see the library.
//! It takes no word of its own ([`atomos_polkit_agent::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_polkit_agent::command_line::COMMAND_LINE;

fn main() -> std::process::ExitCode {
    // What GTK and the libraries under it say, in the program's journal
    // (decision 0256).
    atomos_desktop_kit::journal::library::install(atomos_journal::Process);
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return std::process::ExitCode::from(status);
    }
    atomos_polkit_agent::program::run()
}
