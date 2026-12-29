// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-console-host`, the Console's host-spawn service: started by the
//! session bus on the first call to `de.ts13.atomos.ConsoleHost`, as the
//! person's user service `atomos-console-host.service`, and ended after a
//! minute without one ([`atomos_console_host`]). It takes no word of its
//! own ([`atomos_console_host::command_line`]) and answers `--help` and
//! `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::Path;
use std::process::ExitCode;

use atomos_console_host::command_line::COMMAND_LINE;
use atomos_console_host::inspect::Kernel;
use atomos_console_host::manager;
use atomos_console_host::service::{self, Settings};
use atomos_console_host::shell;
use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::Connection;
use atomos_journal::Priority;
use atomos_journal::message::console_host::CONSOLE_HOST_ENDED;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return ExitCode::from(status);
    }
    let address = match address::of_the_process(Bus::Session) {
        Ok(address) => address,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &CONSOLE_HOST_ENDED,
                atomos_error::said(&error),
            );
            return ExitCode::FAILURE;
        }
    };
    let settings = Settings {
        shell: shell::login_shell(std::env::var_os("SHELL").as_deref().map(Path::new)),
        kernel: Kernel::default(),
        idle: service::IDLE,
    };
    let served = Connection::open(&address, manager::PATIENCE)
        .map_err(service::Error::from)
        .and_then(|mut connection| {
            service::run(&mut connection, &settings, &mut atomos_journal::Process)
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
