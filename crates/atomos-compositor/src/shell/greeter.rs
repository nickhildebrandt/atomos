// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter: the one client of a compositor in greeter mode
//! (`docs/desktop/login.md`, roadmap M22.17), `atomos-greeter`, GNOME's login
//! screen, started by the compositor on what it connected itself and on
//! nothing else -- in greeter mode no public Wayland socket is ever bound.
//!
//! It is started as a component is (`supervisor::spawned`, the one
//! way the compositor starts a program): the path the compositor's
//! `--greeter` names, with no argument; standard input
//! `/dev/null`, standard output and error the compositor's; at
//! [`LOGIN_SOCKET_NUMBER`] the connection to the login daemon the
//! compositor made ([`crate::login_daemon::connected`]), whose copy here is closed
//! once the greeter runs, so that the greeter holds the only one; at
//! [`WAYLAND_SOCKET_NUMBER`] the far end of the pair whose near end the
//! compositor serves in the role [`ShellRole::Greeter`] -- served before
//! the greeter is started, so that no greeter runs that the compositor
//! does not serve; every other descriptor closed. The environment is a
//! component's ([`super::supervisor::PASSED`], and the runtime directory
//! and the session's bus of the [`SessionLocations`]) with [`LOGIN_SOCKET`] and
//! [`WAYLAND_SOCKET`](super::supervisor::WAYLAND_SOCKET) naming the two numbers, as `atomos-login-client`'s
//! `connection` and GTK read them. The login variable and its number are
//! written here again, not taken from `atomos-login-client`, a GTK program
//! the compositor does not link; the greeter's own tests hold the two the
//! same (`crates/atomos-login-client/src/connection.rs`).
//!
//! **The compositor ends with it.** A greeter that ends is not started
//! again here: the compositor ends, with the greeter's exit status as its
//! own ([`Ended::status`]), and its unit decides what follows -- a new
//! greeter on a new connection to the daemon, or, after three failures in a
//! minute, the recovery console (DQ-18). A restart inside the compositor
//! would hand the new greeter no connection the daemon has not judged
//! already, and would hide each failure from the unit's count.
//!
//! [`ShellRole::Greeter`]: atomos_wayland_protocols::role::ShellRole::Greeter

use std::ffi::{CStr, OsString};
use std::io;
use std::os::fd::{AsFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;

use atomos_syscall::io::retry_on_intr;
use atomos_syscall::process::{ChildStatus, pidfd_send_signal, waitid_pidfd};
use atomos_syscall_process::process::{Signal, WaitIdOptions};

use super::supervisor::{WAYLAND_SOCKET_NUMBER, executed, how, passed, spawned};
use crate::session::SessionLocations;

/// The variable the login daemon's connection is named in, as
/// `atomos-login-client`'s `connection::VARIABLE` reads it.
pub const LOGIN_SOCKET: &str = "ATOMOS_LOGIN_SOCKET";

/// The number the login daemon's connection is at in the greeter: the
/// first after the standard streams, the one number
/// `atomos-login-client`'s `connection::NUMBER` takes.
pub const LOGIN_SOCKET_NUMBER: RawFd = 3;

/// The two variables naming the sockets' numbers, as [`LOGIN_SOCKET`],
/// [`WAYLAND_SOCKET`](super::supervisor::WAYLAND_SOCKET), [`LOGIN_SOCKET_NUMBER`] and
/// [`WAYLAND_SOCKET_NUMBER`] say.
const SOCKET_VARIABLES: [&CStr; 2] = [c"ATOMOS_LOGIN_SOCKET=3", c"WAYLAND_SOCKET=4"];

/// The greeter running: its pidfd, which becomes readable when it ends.
#[derive(Debug)]
pub struct Greeter {
    process: Arc<OwnedFd>,
}

/// How the greeter ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended(pub ChildStatus);

impl Ended {
    /// The compositor's exit status, the greeter's own: its exit code where
    /// it exited -- which the kernel keeps to 0 to 255 --, 1 where a signal
    /// ended it.
    #[must_use]
    pub fn status(self) -> u8 {
        match self.0 {
            ChildStatus::Exited(code) => u8::try_from(code).unwrap_or(1),
            ChildStatus::Killed(_) | ChildStatus::Dumped(_) => 1,
        }
    }

    /// What is said of it: the compositor ends with it.
    #[must_use]
    pub fn said(self) -> String {
        format!(
            "the greeter ended ({}); the compositor ends with it",
            how(self.0)
        )
    }
}

impl Greeter {
    /// The greeter started from `program` on `login`, the login daemon's
    /// connection, and on `wayland`, the far end of the Wayland socket whose
    /// near end the compositor serves already in the greeter's role, with
    /// the variables of `environment` a component is handed and the
    /// session's `locations`. Both are
    /// closed here once the greeter holds them.
    ///
    /// # Errors
    ///
    /// Where the program cannot be started.
    pub fn start(
        program: &Path,
        login: UnixStream,
        wayland: UnixStream,
        environment: impl IntoIterator<Item = (OsString, OsString)>,
        locations: &SessionLocations,
    ) -> Result<Self, io::Error> {
        let process = spawned(
            &executed(program),
            &[],
            &passed(environment, locations),
            &SOCKET_VARIABLES,
            [
                (login.as_fd(), LOGIN_SOCKET_NUMBER),
                (wayland.as_fd(), WAYLAND_SOCKET_NUMBER),
            ],
        )?;
        // The compositor's own copies closed: the greeter holds the only
        // ones.
        drop((login, wayland));
        Ok(Self {
            process: Arc::new(process),
        })
    }

    /// Its pidfd, for the loop to watch: readable once it ended.
    #[must_use]
    pub fn process(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.process)
    }

    /// How it ended, where it has: waited for through its pidfd.
    #[must_use]
    pub fn ended(&self) -> Option<Ended> {
        // An error is ECHILD alone, where another waited for the child,
        // which nothing in the compositor does: it is read as running.
        waitid_pidfd(
            self.process.as_fd(),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
        )
        .ok()
        .flatten()
        .map(Ended)
    }

    /// Ends it by `SIGKILL`, and waits for it: the compositor stops. One
    /// already gone is no failure.
    pub fn stop(&self) {
        let _ = pidfd_send_signal(self.process.as_fd(), Signal::KILL);
        let _ = retry_on_intr(|| waitid_pidfd(self.process.as_fd(), WaitIdOptions::EXITED));
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;

    use super::super::supervisor::{WAYLAND_SOCKET, WAYLAND_SOCKET_NUMBER};
    use super::{Ended, LOGIN_SOCKET, LOGIN_SOCKET_NUMBER, SOCKET_VARIABLES};

    #[test]
    fn the_variables_name_the_numbers_the_sockets_are_placed_at() {
        assert_eq!(
            SOCKET_VARIABLES.map(|variable| variable.to_string_lossy().into_owned()),
            [
                format!("{LOGIN_SOCKET}={LOGIN_SOCKET_NUMBER}"),
                format!("{WAYLAND_SOCKET}={WAYLAND_SOCKET_NUMBER}"),
            ]
        );
    }

    #[test]
    fn the_compositor_ends_with_the_greeter_s_status() {
        // Partition: each way a process ends.
        for (status, code, said) in [
            (
                ChildStatus::Exited(0),
                0,
                "the greeter ended (exit status: 0); the compositor ends with it",
            ),
            (
                ChildStatus::Exited(69),
                69,
                "the greeter ended (exit status: 69); the compositor ends with it",
            ),
            (
                ChildStatus::Killed(Signal::KILL),
                1,
                "the greeter ended (signal: 9); the compositor ends with it",
            ),
            (
                ChildStatus::Dumped(Signal::from_raw(11)),
                1,
                "the greeter ended (signal: 11, core dumped); the compositor ends with it",
            ),
        ] {
            assert_eq!(Ended(status).status(), code, "{status:?}");
            assert_eq!(Ended(status).said(), said);
        }
    }
}
