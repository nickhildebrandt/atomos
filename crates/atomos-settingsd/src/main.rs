// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-settingsd`: the settings daemon of a person's session on the
//! atomos Desktop (decision 0215), a user service started with the
//! graphical session.
//!
//! It takes no word of its own ([`atomos_settingsd::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_settingsd::command_line::COMMAND_LINE;
use atomos_settingsd::program::{Daemon, Pace, Places, say};

fn main() -> std::process::ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        return std::process::ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let places = Places::of(atomos_syscall::process::getuid().as_raw(), |name| {
        std::env::var(name).ok()
    });
    let mut daemon = match places.and_then(|places| Daemon::start(places, Pace::MACHINE, journal)) {
        Ok(daemon) => daemon,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!("the daemon could not start: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    // Watched with WatchdogSec=120s by its unit (roadmap M22.72): told
    // alive once a minute, R22.5's one wake.
    let mut systemd = Systemd::of_the_process();
    systemd.tell("READY=1");
    loop {
        if let Err(error) = daemon.serve_once(journal, &mut systemd) {
            say(
                journal,
                Priority::Error,
                format_args!("the daemon ends: {}", said(&error)),
            );
            return std::process::ExitCode::FAILURE;
        }
    }
}
