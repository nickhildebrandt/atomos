// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`: the time service (decision 0207), its role named by its
//! command, as each of its units runs it ([`atomos_time::command_line`],
//! [`atomos_time::program`]). It answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_time::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    atomos_time::program::run(&invocation)
}
