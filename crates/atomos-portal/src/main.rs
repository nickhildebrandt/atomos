// SPDX-License-Identifier: Apache-2.0

//! `atomos-portal`: atomos's own portal front end (decision 0227), the
//! person's `atomos-portal.service`, started by systemd when an app first
//! asks the session's bus for `org.freedesktop.portal.Desktop`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use atomos_dbus::connection::Connection;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_portal::dconf;
use atomos_portal::say;
use atomos_portal::service::{NAME, PATIENCE, Places, Portal};
use atomos_portal::settings::Direction;

/// `RequestName`'s `DO_NOT_QUEUE`: the name now, or not at all.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer for the name's new owner.
const PRIMARY_OWNER: u32 = 1;

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let Some(address) = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok() else {
        say(
            journal,
            Priority::Error,
            "the session's bus is not named: DBUS_SESSION_BUS_ADDRESS is not set",
        );
        return std::process::ExitCode::FAILURE;
    };
    let mut portal = Portal::new(places(), journal);
    let mut connection = match Connection::open(&address, PATIENCE) {
        Ok(connection) => connection,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!("the session's bus could not be reached: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    if let Err(error) = portal.follow(&mut connection, journal) {
        say(
            journal,
            Priority::Error,
            format_args!("dconf could not be followed: {}", said(&error)),
        );
        return std::process::ExitCode::FAILURE;
    }
    match connection.request_name(
        const { ReverseDomainName::standard(Standard::FreeDesktop, NAME) },
        DO_NOT_QUEUE,
        PATIENCE,
    ) {
        Ok(PRIMARY_OWNER) => {}
        Ok(_) => {
            say(
                journal,
                Priority::Error,
                format_args!("{NAME} is held by another program"),
            );
            return std::process::ExitCode::FAILURE;
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!("{NAME} could not be taken: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    }
    match portal.serve(&mut connection, journal) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!("the session's bus failed: {}", said(&error)),
            );
            std::process::ExitCode::FAILURE
        }
    }
}

/// Where the person's files are, as the session's environment says --
/// the XDG Base Directory Specification's defaults where it says nothing.
fn places() -> Places {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    let directory = |variable: &str, fallback: &str| {
        std::env::var_os(variable)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(fallback))
    };
    let uid = atomos_syscall::process::getuid().as_raw();
    let data = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|dirs| !dirs.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
    Places {
        uid,
        dconf: dconf::Places {
            uid,
            named: std::env::var("DCONF_PROFILE").ok(),
            mandatory: PathBuf::from("/run/dconf/user"),
            system: PathBuf::from("/etc/dconf"),
            data: data.split(':').map(PathBuf::from).collect(),
            runtime: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            config: directory("XDG_CONFIG_HOME", ".config"),
        },
        schemas: PathBuf::from("/usr/share/glib-2.0/schemas/gschemas.compiled"),
        desktops: std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .split(':')
            .filter(|desktop| !desktop.is_empty())
            .map(str::to_owned)
            .collect(),
        direction: Direction::of_environment(|name| std::env::var(name).ok()),
        data: directory("XDG_DATA_HOME", ".local/share"),
        processes: PathBuf::from("/proc"),
        mount_table: PathBuf::from(atomos_mounts::MOUNTINFO),
    }
}
