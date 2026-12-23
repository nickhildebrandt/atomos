// SPDX-License-Identifier: Apache-2.0

//! `atomos-hotplug`: the service that decides which interface of a USB
//! device gets its driver, and when (decision 0310; the owner, 2026-12-23
//! 06:24), started by systemd on every machine whose kernel holds new USB
//! devices.
//!
//! - `atomos-hotplug serve`: a machine with no local session, where nobody
//!   is ever present -- a server, a router;
//! - `atomos-hotplug serve --seat seat0`: a machine a person sits at, whose
//!   presence logind says;
//! - `atomos-hotplug open`: every gate opened, where the service could not
//!   run ([`atomos_hotplug::opening`]).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_error::said;
use atomos_hotplug::kernel::Kernel;
use atomos_hotplug::program::{self, Places};
use atomos_hotplug::{opening, say};
use atomos_init::peripherals::bus::Bus;
use atomos_journal::Priority;

/// Where the kernel's modules are, by its release.
const MODULES: &str = "/usr/lib/modules";

/// The service's runtime directory, which its unit keeps until the machine stops.
const RUNTIME: &str = "/run/atomos-hotplug";

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    // Which atomos made it, its one argument `--version` (decision 0068).
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = &mut std::io::stderr().lock();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let seat = match words.as_slice() {
        ["open"] => {
            return ExitCode::from(u8::from(!opening::open(
                &Bus::under(Path::new("/sys")),
                Path::new(RUNTIME),
                journal,
            )));
        }
        ["serve"] => None,
        ["serve", "--seat", seat] => Some(*seat),
        _ => {
            say(
                journal,
                Priority::Error,
                "it is run as `atomos-hotplug serve [--seat <seat>]` or `atomos-hotplug open`",
            );
            return ExitCode::from(2);
        }
    };
    let kernel = match Kernel::open() {
        Ok(kernel) => kernel,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let places = Places {
        sys: PathBuf::from("/sys"),
        runtime: PathBuf::from(RUNTIME),
        modules: Path::new(MODULES).join(release.trim()),
        bus: atomos_dbus::address::SYSTEM_BUS.to_owned(),
    };
    let socket = std::env::var("NOTIFY_SOCKET").ok();
    let mut ready = || {
        // Nobody to tell where systemd did not start it.
        let _ = atomos_journal::notify::notify(socket.as_deref(), "READY=1");
    };
    program::serve(&places, seat, &kernel, &mut ready, journal);
    ExitCode::FAILURE
}
