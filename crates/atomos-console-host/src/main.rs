// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-console-host`, the Console's host-spawn service: started by the
//! session bus on the first call to `de.ts13.atomos.ConsoleHost`, as the
//! person's user service `atomos-console-host.service`, and ended after a
//! minute without one ([`atomos_console_host`]).

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_console_host::inspect::Kernel;
use atomos_console_host::manager;
use atomos_console_host::service::{self, Settings};
use atomos_console_host::shell;
use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::Connection;
use atomos_journal::Priority;
use atomos_journal::message::console_host::CONSOLE_HOST_ENDED;

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let Some(address) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") else {
        atomos_journal::say(
            Priority::Error,
            &CONSOLE_HOST_ENDED,
            "no session bus is named (DBUS_SESSION_BUS_ADDRESS)",
        );
        return ExitCode::FAILURE;
    };
    let settings = Settings {
        shell: shell::login_shell(std::env::var_os("SHELL").as_deref().map(Path::new)),
        kernel: Kernel::default(),
        idle: service::IDLE,
    };
    // The system bus, where PID 1 names the person's manager: the one
    // `DBUS_SYSTEM_BUS_ADDRESS` names, or where the D-Bus specification
    // puts it.
    let system = std::env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap_or_else(|_| SYSTEM_BUS.to_owned());
    let served = Connection::open(&address.to_string_lossy(), manager::PATIENCE)
        .map_err(service::Error::from)
        .and_then(|session| {
            Connection::open(&system, manager::PATIENCE)
                .map(|system| (session, system))
                .map_err(service::Error::System)
        })
        .and_then(|(mut connection, mut system)| {
            service::run(
                (&mut connection, &mut system),
                &settings,
                &mut atomos_journal::Process,
            )
        });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &CONSOLE_HOST_ENDED,
                atomos_error::said(&error),
            );
            ExitCode::FAILURE
        }
    }
}
