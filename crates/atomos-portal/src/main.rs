// SPDX-License-Identifier: Apache-2.0

//! `atomos-portal`: atomos's own portal front end (decision 0227), the
//! person's `atomos-portal.service`, started by systemd when an app first
//! asks the session's bus for `org.freedesktop.portal.Desktop`.
//!
//! It takes no word of its own ([`atomos_portal::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::Connection;
use atomos_directories::{Base, Directories};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::portal::PORTAL_ENDED;
use atomos_portal::command_line::COMMAND_LINE;
use atomos_portal::dconf;
use atomos_portal::service::{NAME, PATIENCE, Places, Portal};
use atomos_portal_interface::Direction;

/// `RequestName`'s `DO_NOT_QUEUE`: the name now, or not at all.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer for the name's new owner.
const PRIMARY_OWNER: u32 = 1;

fn main() -> std::process::ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return std::process::ExitCode::from(status);
    }
    let journal: &mut dyn atomos_journal::Journal = &mut atomos_journal::Process;
    let address = match address::of_the_process(Bus::Session) {
        Ok(address) => address,
        Err(error) => {
            journal.say(
                Priority::Error,
                &PORTAL_ENDED,
                format_args!("the session's bus is not named: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let places = match places() {
        Ok(places) => places,
        Err(error) => {
            journal.say(
                Priority::Error,
                &PORTAL_ENDED,
                format_args!("the person's files have no place: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let portal = Portal::new(places, journal);
    let mut connection = match Connection::open(&address, PATIENCE) {
        Ok(connection) => connection,
        Err(error) => {
            journal.say(
                Priority::Error,
                &PORTAL_ENDED,
                format_args!("the session's bus could not be reached: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut portal = match portal.follow(&mut connection, journal) {
        Ok(serving) => serving,
        Err(error) => {
            journal.say(
                Priority::Error,
                &PORTAL_ENDED,
                format_args!("dconf could not be followed: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    match connection.request_name(NAME, DO_NOT_QUEUE, PATIENCE) {
        Ok(PRIMARY_OWNER) => {}
        Ok(_) => {
            journal.say(
                Priority::Error,
                &PORTAL_ENDED,
                format_args!("{NAME} is held by another program"),
            );
            return std::process::ExitCode::FAILURE;
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &PORTAL_ENDED,
                format_args!("{NAME} could not be taken: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    }
    match portal.serve(&mut connection, journal) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            journal.say(
                Priority::Error,
                &PORTAL_ENDED,
                format_args!("the session's bus failed: {}", said(&error)),
            );
            std::process::ExitCode::FAILURE
        }
    }
}

/// Where the person's files are, as the session's environment says --
/// the XDG Base Directory Specification's defaults where it says nothing,
/// by the one reader of a person's directories.
fn places() -> Result<Places, atomos_directories::Error> {
    let directories = Directories::of_this_process();
    let uid = atomos_syscall::process::getuid().as_raw();
    Ok(Places {
        uid,
        dconf: dconf::Places {
            uid,
            named: std::env::var("DCONF_PROFILE").ok(),
            mandatory: PathBuf::from("/run/dconf/user"),
            system: PathBuf::from("/etc/dconf"),
            data: directories.data_directories().to_vec(),
            runtime: directories.runtime().ok().map(Path::to_path_buf),
            config: directories.base(Base::Config)?.to_path_buf(),
        },
        schemas: PathBuf::from("/usr/share/glib-2.0/schemas/gschemas.compiled"),
        desktops: std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .split(':')
            .filter(|desktop| !desktop.is_empty())
            .map(str::to_owned)
            .collect(),
        direction: Direction::of_environment(|name| std::env::var(name).ok()),
        data: directories.base(Base::Data)?.to_path_buf(),
        processes: PathBuf::from("/proc"),
        mount_table: PathBuf::from(atomos_mounts::MOUNTINFO),
    })
}
