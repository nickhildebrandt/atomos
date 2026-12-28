// SPDX-License-Identifier: Apache-2.0

//! `atomos-device-signer`: started by systemd for its socket, which it is
//! handed as its standard input (`StandardInput=socket`), it answers until
//! no connection came for a while, then ends. It takes no word of its own
//! ([`atomos_device_signer::command_line`]) and answers `--help` and
//! `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::path::Path;

use atomos_device_signer::command_line::COMMAND_LINE;
use atomos_device_signer::operations::Machine;
use atomos_device_signer::program;
use atomos_device_signer::serving::IDLE;
use atomos_journal::Priority;

/// A line to the journal, its priority first, as systemd reads standard
/// error.
#[expect(
    clippy::print_stderr,
    reason = "a line for the journal, which systemd reads from the program's standard error (CONTRIBUTING.md §6b)"
)]
fn say(priority: Priority, text: impl std::fmt::Display) {
    eprintln!("<{}>atomos-device-signer: {text}", priority.level());
}

fn main() -> std::process::ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        return std::process::ExitCode::from(status);
    }
    std::process::ExitCode::from(program::run(
        Path::new(atomos_signer::admission::ADMISSIONS),
        std::io::stdin().as_fd().try_clone_to_owned(),
        Machine::this(),
        IDLE,
        &mut |priority, line| say(priority, line),
    ))
}
