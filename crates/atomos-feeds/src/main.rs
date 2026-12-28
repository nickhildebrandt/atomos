// SPDX-License-Identifier: Apache-2.0

//! `atomos-feeds`: the fetcher of the lists a machine goes by (decisions
//! 0089 and 0092), which its timer starts as `atomos-feeds fetch`, and the
//! firewall's loader, `atomos-feeds load` and `atomos-feeds settle` -- its
//! work said by its command ([`atomos_feeds::command_line`],
//! [`atomos_feeds::program`]). It answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_feeds::command_line::COMMAND_LINE;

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
    #[expect(
        clippy::disallowed_methods,
        reason = "`atomos-feeds metrics` answers the connection systemd accepted at the sets' socket, handed as its standard input and output (decision 0324), never a person"
    )]
    let connection: (&mut dyn std::io::BufRead, &mut dyn std::io::Write) =
        (&mut std::io::stdin().lock(), &mut std::io::stdout().lock());
    ExitCode::from(atomos_feeds::program::run(
        &invocation,
        &atomos_feeds::program::Context::of_the_machine(),
        connection,
        &mut atomos_journal::Process,
    ))
}
