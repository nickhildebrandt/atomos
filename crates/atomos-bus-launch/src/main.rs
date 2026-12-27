// SPDX-License-Identifier: Apache-2.0

//! `atomos-bus-launch`: the launcher of atomos's own D-Bus broker (roadmap
//! M22.37), a service of atomos's one table of programs
//! (`atomos_programs::BUS_LAUNCH`, `/usr/lib/atomos/atomos-bus-launch`),
//! which starts the broker, `atomos-bus`, and is started by the bus's unit for its socket
//! (`dbus.socket`): `atomos-bus-launch system [--monitored]`, or `session
//! <user ID> [--monitored]` for the person's bus, whose names it starts
//! as the person's units of the system's manager.
//!
//! It takes the socket systemd hands it, compiles the bus's policy, starts
//! the broker confined with its end of the controller, and judges each
//! connection the broker hands it by its unit before the connection's
//! `Hello` is answered; it ends once the broker has, and the broker with
//! it. The work is the broker's library's, `atomos_bus::launcher`, where
//! the broker's own tests drive it.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    atomos_bus::launcher::main(
        Path::new(atomos_bus::launcher::BROKER),
        atomos_bus::launcher::Places::machine(),
    )
}
