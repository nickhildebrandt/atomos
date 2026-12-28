// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-settingsd`: the settings daemon of a person's session on the
//! atomos Desktop (decision 0215), a user service started with the
//! graphical session.

#![forbid(unsafe_code)]

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::settingsd::{SETTINGSD_ENDED, SETTINGSD_NOT_STARTED};
use atomos_journal::notify::{Supervisor as _, Systemd, last_words};
use atomos_settingsd::program::{COMPOSITOR_SOCKET, Daemon, Error, Pace, Places};

fn main() -> std::process::ExitCode {
    // What the compositor handed, first, on the process's one thread,
    // before any library runs (`take_inherited`): its connection.
    let compositor = atomos_syscall::io::take_inherited(&[COMPOSITOR_SOCKET])
        .map(|mut handed| handed.named(COMPOSITOR_SOCKET));
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let places = compositor.map_err(Error::Handed).and_then(|compositor| {
        Places::of(
            atomos_syscall::process::getuid().as_raw(),
            |name| std::env::var_os(name),
            compositor,
        )
    });
    let mut daemon = match places.and_then(|places| Daemon::start(places, Pace::MACHINE, journal)) {
        Ok(daemon) => daemon,
        Err(error) => {
            // Its last words, after systemd is told it stops: they go by
            // its stream and keep its unit, though it ends at once
            // (decision 0256 §1).
            last_words(&mut Systemd::of_the_process(), || {
                atomos_journal::say(
                    Priority::Error,
                    &SETTINGSD_NOT_STARTED,
                    format_args!("the daemon could not start: {}", said(&error)),
                );
            });
            return std::process::ExitCode::FAILURE;
        }
    };
    // Watched with WatchdogSec=120s by its unit (roadmap M22.72): told
    // alive once a minute, R22.5's one wake.
    let mut systemd = Systemd::of_the_process();
    systemd.tell("READY=1");
    loop {
        if let Err(error) = daemon.serve_once(journal, &mut systemd) {
            last_words(&mut systemd, || {
                atomos_journal::say(
                    Priority::Error,
                    &SETTINGSD_ENDED,
                    format_args!("the daemon ends: {}", said(&error)),
                );
            });
            return std::process::ExitCode::FAILURE;
        }
    }
}
