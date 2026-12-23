// SPDX-License-Identifier: Apache-2.0

//! `atomos-bus-launch`: the launcher of atomos's own D-Bus broker (roadmap
//! M22.37), installed as `/usr/libexec/atomos/atomos-bus-launch` beside the
//! broker, `atomos-bus`, and started by the bus's unit for its socket
//! (`dbus.socket`): `atomos-bus-launch system|session [--monitored]`.
//!
//! It takes the socket systemd hands it, compiles the bus's policy, starts
//! the broker confined with its end of the controller, and judges each
//! connection the broker hands it by its unit before the connection's
//! `Hello` is answered; it ends once the broker has, and the broker with
//! it. The work is the broker's library's, `atomos_bus::launcher`, where
//! the broker's own tests drive it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    atomos_bus::launcher::main(Path::new(atomos_bus::launcher::BROKER))
}
