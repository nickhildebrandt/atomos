// SPDX-License-Identifier: Apache-2.0

//! atomos's power service: the power profile written to the machine's
//! hardware at its start and kept as people choose, programs hold and the
//! battery runs low ([`atomos_power::program`]).
//!
//! It takes no word of its own ([`atomos_power::command_line`]); systemd
//! starts it, handing it its socket as its standard input
//! (`atomos-power.socket`), `SIGTERM` stops it, and what it says goes to
//! the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::process::ExitCode;

use atomos_journal::notify::Systemd;
use atomos_power::command_line::COMMAND_LINE;
use atomos_power::program::{Kernel, Pace, Places, serve};
use atomos_syscall_process::process::Signal;

fn main() -> ExitCode {
    // Its last line, that SIGTERM stopped it, comes right before it
    // ends: journald learns a datagram's unit from its sender's /proc,
    // which an ended process no longer has, and a stream's as it is opened
    // (decision 0256, roadmap M0.206), so the line goes by the stream that
    // its unit hands the journal (`StandardError=journal`).
    let _ = atomos_journal::keep_the_stream();
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    // systemd's word to stop is blocked first by `serve`, which no thread
    // is started before.
    ExitCode::from(serve(
        &Places::machine(),
        std::io::stdin().as_fd().try_clone_to_owned(),
        &mut Systemd::of_the_process(),
        Kernel::open(),
        journal,
        Pace::MACHINE,
        &[Signal::TERM],
    ))
}
