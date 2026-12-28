// SPDX-License-Identifier: GPL-3.0-or-later

//! The polkit authentication agent of a person's session: see the library.
//! It takes no word of its own ([`atomos_polkit_agent::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_polkit_agent::command_line::COMMAND_LINE;

fn main() -> std::process::ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        return std::process::ExitCode::from(status);
    }
    atomos_polkit_agent::program::run()
}
