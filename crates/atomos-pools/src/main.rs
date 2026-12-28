// SPDX-License-Identifier: Apache-2.0

//! `atomos-pools create POOL DISKS LAYOUT CARRIED`, `atomos-pools created
//! POOL DISKS LAYOUT CARRIED GUID`, `atomos-pools import POOL CARRIED` and
//! `atomos-pools arc`: the check of a pool's members before the machine
//! creates the pool at its first start, the GUID it was created with kept,
//! and that GUID said for its import (Q-370), which the pool's units run;
//! and the ARC's most, which its unit writes. It says `recorded <guid>`,
//! `made <guid>` or `create <vdevs>` on its standard output, or why not at
//! the journal's error level on its standard error, and exits 1
//! ([`atomos_pools`]). Its command line is read by its tree
//! ([`atomos_pools::command_line`]): it answers `--help` and `--version`,
//! and refuses any other word with status 2.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_pools::command_line::COMMAND_LINE;

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() {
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
        ControlFlow::Break(status) => std::process::exit(i32::from(status)),
    };
    let until = std::time::Instant::now() + atomos_pools::PATIENCE;
    let (out, code) = atomos_pools::run(
        &invocation,
        &atomos_pools::Machine::this(),
        until,
        &mut atomos_journal::Process,
    );
    print!("{out}");
    std::process::exit(code);
}
