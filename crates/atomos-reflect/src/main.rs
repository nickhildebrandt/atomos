// SPDX-License-Identifier: Apache-2.0

//! `atomos-reflect`: the reflector of multicast DNS and SSDP (decision
//! 0284), one instance for each, `atomos-reflect@mdns.service` and
//! `atomos-reflect@ssdp.service`. Its command line,
//! `atomos-reflect PROTOCOL TABLE` ([`atomos_reflect::command_line`]): the
//! protocol, `mdns` or `ssdp`, and the table's path, which its unit names
//! (`/usr/lib/atomos/reflect/table.json`); it answers `--help` and
//! `--version` too.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_journal::notify::Systemd;
use atomos_reflect::command_line::COMMAND_LINE;

#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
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
    ExitCode::from(atomos_reflect::serving::run(
        &invocation,
        &mut Systemd::of_the_process(),
        &mut std::io::stderr().lock(),
    ))
}
