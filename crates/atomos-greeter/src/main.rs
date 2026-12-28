// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter of the atomos Desktop: see the library. It takes no word
//! of its own ([`atomos_greeter::command_line`]), and answers `--help` and
//! `--version`; the compositor in greeter mode starts it.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_greeter::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        return ExitCode::from(status);
    }
    atomos_greeter::program::run()
}
