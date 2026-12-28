// SPDX-License-Identifier: Apache-2.0

//! `atomos-update`: the writer of a push, its receiver, the machine's
//! report, the checks of its boots and its minimum version, and what udev
//! links the slots by, of decisions 0067 and 0098 -- one program, which of
//! them said by its command ([`atomos_update::command_line`],
//! [`atomos_update::program`]). It answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_update::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    // It ends when its work is done, often right after its last line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256). Before the tree's reading, whose refusal it says there.
    let _ = atomos_journal::keep_the_stream();
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    ExitCode::from(atomos_update::program::run(
        &invocation,
        std::path::Path::new("/"),
    ))
}
