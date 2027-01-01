// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The greeter of the atomos Desktop: see the library. It reads its words
//! by its tree first ([`atomos_greeter::command_line`]) -- the login
//! daemon's socket, as its unit names it -- and answers `--help` and
//! `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_greeter::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    // What GTK and the libraries under it say, in the program's journal
    // (decision 0256).
    atomos_desktop_kit::journal::library::install(atomos_journal::Process);
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    atomos_greeter::program::run(&invocation)
}
