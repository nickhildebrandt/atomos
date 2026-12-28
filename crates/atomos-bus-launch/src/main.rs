// SPDX-License-Identifier: Apache-2.0

//! `atomos-bus-launch`: the launcher of atomos's own D-Bus broker (roadmap
//! M22.37), a service of atomos's one table of programs
//! (`atomos_programs::BUS_LAUNCH`, `/usr/lib/atomos/atomos-bus-launch`),
//! which starts the broker, `atomos-bus`, and is started by the bus's unit for its socket
//! (`dbus.socket`): `atomos-bus-launch system [--monitored]`, or `session
//! USER-ID [--monitored]` for the person's bus, whose names it starts as
//! the person's units of the system's manager -- read by its tree
//! (`atomos_bus::launcher::command_line`), which answers `--help` and
//! `--version` too.
//!
//! It takes the socket systemd hands it, compiles the bus's policy, starts
//! the broker confined with its end of the controller, and judges each
//! connection the broker hands it by its unit before the connection's
//! `Hello` is answered; it ends once the broker has, and the broker with
//! it. The work is the broker's library's, `atomos_bus::launcher`, where
//! the broker's own tests drive it.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::Path;
use std::process::ExitCode;

use atomos_bus::launcher::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    ExitCode::from(atomos_bus::launcher::main(
        &invocation,
        Path::new(atomos_bus::launcher::BROKER),
        atomos_bus::launcher::Places::machine(),
    ))
}
