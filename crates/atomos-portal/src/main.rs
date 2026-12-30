// SPDX-License-Identifier: Apache-2.0

//! `atomos-portal`: atomos's own portal front end (decision 0227), the
//! person's `atomos-portal.service`, started by systemd when an app first
//! asks the session's bus for `org.freedesktop.portal.Desktop`.

#![forbid(unsafe_code)]

use std::fs::File;
use std::path::{Path, PathBuf};

use atomos_dbus::connection::Connection;
use atomos_directories::{Base, Directories};
use atomos_error::said;
use atomos_hardware::pressure::Opener;
use atomos_journal::Priority;
use atomos_journal::message::portal::PORTAL_ENDED;
use atomos_portal::dconf;
use atomos_portal::memory::{self, Level};
use atomos_portal::service::{NAME, PATIENCE, Places, Portal};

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
    let journal: &mut dyn atomos_journal::Journal = &mut atomos_journal::Process;
    // What the unit's service manager handed, taken on the one thread
    // before any other runs: the machine's memory pressure file, once a
    // level (`OpenFile=`, decision 0227 as amended).
    let pressure = memory::handed(
        atomos_syscall::io::take_inherited(&[]).map(|mut inherited| inherited.listening()),
        journal,
    );
    let Some(address) = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok() else {
        journal.say(
            Priority::Error,
            &PORTAL_ENDED,
            "the session's bus is not named: DBUS_SESSION_BUS_ADDRESS is not set",
        );
        return std::process::ExitCode::FAILURE;
    };
    let places = match places(pressure) {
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
/// by the one reader of a person's directories -- and `pressure`, the
/// machine's memory pressure file its unit handed.
fn places(pressure: Vec<(Level, File)>) -> Result<Places, atomos_directories::Error> {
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
        data: directories.base(Base::Data)?.to_path_buf(),
        processes: PathBuf::from("/proc"),
        pressure,
        // The system's service manager opened them, which holds
        // `CAP_SYS_RESOURCE`: the portal is a unit of the system's manager
        // in the person's slice (D-20261223-0720; decision 0227), and
        // `OpenFile=` is opened before the unit's credentials are taken.
        opener: Opener::Privileged,
        power: PathBuf::from(atomos_power_interface::SOCKET),
    })
}
