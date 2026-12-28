// SPDX-License-Identifier: Apache-2.0

//! The hardware test harness's program (decision 0263): one claim asked of
//! the machine it runs on, its record written to standard output as a JSON
//! line and said to the machine's journal. `cargo xtask hardware` copies it
//! to the machine under test for one run; no image carries it. Its command
//! line is read by its tree ([`atomos_hardware_harness::command_line`]),
//! which answers `--help` and `--version` too; what each command does is
//! [`atomos_hardware_harness::command`]'s.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_hardware_harness::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    ExitCode::from(atomos_hardware_harness::command::run(&invocation))
}
