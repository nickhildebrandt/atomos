// SPDX-License-Identifier: Apache-2.0

//! atomos's power service: the power profile written to the machine's
//! hardware at its start and kept as people choose, programs hold and the
//! battery runs low ([`atomos_power::program`]).
//!
//! It takes no word of its own ([`atomos_power::command_line`]); systemd
//! starts it, and what it says goes to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_journal::notify::Systemd;
use atomos_power::command_line::COMMAND_LINE;
use atomos_power::program::{Kernel, Pace, Places, serve};

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    ExitCode::from(serve(
        &Places::machine(),
        &mut Systemd::of_the_process(),
        Kernel::open(),
        journal,
        Pace::MACHINE,
    ))
}
