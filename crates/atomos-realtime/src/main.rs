// SPDX-License-Identifier: Apache-2.0

//! `atomos-realtime`: the grant of realtime scheduling (decision 0253),
//! started by the system bus through systemd for its name's first call,
//! and serving until the bus ends. It connects to the system bus, or to
//! the one `DBUS_SYSTEM_BUS_ADDRESS` names, as every D-Bus client does
//! (`atomos_dbus::address::of`); its unit names none.
//!
//! It takes no word of its own ([`atomos_realtime::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::Connection;
use atomos_journal::Priority;
use atomos_journal::message::realtime::REALTIME_SERVICE_FAILED;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_peer::Roots;
use atomos_realtime::canary::Watch;
use atomos_realtime::command_line::COMMAND_LINE;
use atomos_realtime::grant::Machine;
use atomos_realtime::service::{self, Bounds, Settings};

/// How long a call of the service's own to the bus is waited for.
const PATIENCE: Duration = Duration::from_secs(25);

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let address = match address::of_the_process(Bus::System) {
        Ok(address) => address,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &REALTIME_SERVICE_FAILED,
                atomos_error::said(&error),
            );
            return ExitCode::FAILURE;
        }
    };
    let settings = Settings {
        roots: Roots::machine(),
        proc: PathBuf::from("/proc"),
        scheduler: &Machine,
        patience: PATIENCE,
        bounds: Bounds::default(),
        watch: Watch::default(),
        clock: Instant::now,
    };
    let served = Connection::open(&address, PATIENCE)
        .map_err(service::Error::from)
        .and_then(|mut connection| {
            service::serve(&mut connection, &settings, journal, || {
                Systemd::of_the_process().tell("READY=1");
            })
        });
    match served {
        // The bus ended, as it does when the machine stops: systemd says
        // the unit's end.
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &REALTIME_SERVICE_FAILED,
                atomos_error::said(&error),
            );
            ExitCode::FAILURE
        }
    }
}
