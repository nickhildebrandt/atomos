// SPDX-License-Identifier: Apache-2.0

//! `atomos-ingress`: the XDP ingress program's own, which its units start
//! as `load` and `unload`, `attach` and `detach` ([`atomos_ingress::program`]),
//! `clients` ([`atomos_ingress::clients`]), and `assess`
//! ([`atomos_ingress::assessment`]) -- its command line read by its tree
//! ([`atomos_ingress::command_line`]), which answers `--help` and
//! `--version` too.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_ingress::command_line::{ASSESS, CLIENTS, COMMAND_LINE};
use atomos_ingress::program::{self, Context};
use atomos_ingress::xdp::loader::Pinned;

fn main() -> std::process::ExitCode {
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
        ControlFlow::Break(status) => return std::process::ExitCode::from(status),
    };
    let journal = &mut atomos_journal::Process;
    let context = Context::of_the_machine();
    let pinned = &mut Pinned::at(&context.pins);
    let command = invocation.command();
    std::process::ExitCode::from(if std::ptr::eq(command, &raw const ASSESS) {
        atomos_ingress::assessment::run(
            &invocation,
            &context,
            (pinned, atomos_ingress::assessment::PATIENCE),
            journal,
        )
    } else if std::ptr::eq(command, &raw const CLIENTS) {
        let supervisor = &mut atomos_journal::notify::Systemd::of_the_process();
        atomos_ingress::clients::serve(&invocation, &context, (pinned, supervisor), journal, None)
    } else {
        program::run(&invocation, &context, pinned, journal)
    })
}
