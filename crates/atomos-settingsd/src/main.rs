// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-settingsd`: the settings daemon of a person's session on the
//! atomos Desktop (decision 0215), a user service started with the
//! graphical session.

#![forbid(unsafe_code)]

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_settingsd::program::{Daemon, Pace, Places, say};

#[expect(
    clippy::disallowed_methods,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its journal lines -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return std::process::ExitCode::SUCCESS;
    }
    let journal = &mut std::io::stderr().lock();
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
