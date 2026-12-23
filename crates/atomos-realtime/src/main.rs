// SPDX-License-Identifier: Apache-2.0

//! `atomos-realtime`: the grant of realtime scheduling (decision 0253),
//! started by the system bus through systemd for its name's first call,
//! and serving until the bus ends. It connects to the system bus, or to
//! the one `DBUS_SYSTEM_BUS_ADDRESS` names, as every D-Bus client does;
//! its unit names none.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::Connection;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_peer::Roots;
use atomos_realtime::canary::Watch;
use atomos_realtime::grant::Machine;
use atomos_realtime::service::{self, Bounds, Settings};

/// How long a call of the service's own to the bus is waited for.
const PATIENCE: Duration = Duration::from_secs(25);

#[expect(
    clippy::disallowed_methods,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    let journal = &mut std::io::stderr();
    let address =
        std::env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap_or_else(|_| SYSTEM_BUS.to_owned());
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
        Ok(()) => {
            service::say(
                journal,
                Priority::Info,
                format_args!("the system bus ended"),
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            service::say(
                journal,
                Priority::Error,
                format_args!("{}", atomos_error::said(&error)),
            );
            ExitCode::FAILURE
        }
    }
}
