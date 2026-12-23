// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's components started and kept running: each its own process
//! (the rulebook's R22.38, desktop-quality ST-1), started by the compositor
//! on two sockets it connected itself (R22.34), and started again with
//! [`backoff`](super::backoff) when it ends.
//!
//! A component is the shell's program, [`PROGRAM`], with its role's word
//! ([`ShellRole::word`]) as its one argument, started by `atomos-syscall`'s
//! `pidfd_spawn` with an explicit map of descriptors and nothing else
//! (CONTRIBUTING §3, decision 0139): standard input `/dev/null`, standard
//! output and error the compositor's, so that the component's lines go to
//! the same journal; [`SHELL_SOCKET_NUMBER`], the connection the component
//! speaks atomos's private protocol on (`atomos_shell_v1`); and
//! [`WAYLAND_SOCKET_NUMBER`], GTK's own connection, which libwayland takes
//! and closes on `exec`. Every
//! other descriptor of the compositor's -- a DRM device, an input device, a
//! library's socket, whether marked close-on-exec or not -- is closed in
//! the child before the program runs. Each socket is the far end of a pair
//! whose near end is handed on with the component's role ([`Started`]), so
//! that what the component may bind can be decided by how it was started
//! and never by what it says.
//!
//! The environment is written whole: [`WAYLAND_SOCKET`] and
//! [`SHELL_SOCKET`], naming the two numbers; `XDG_RUNTIME_DIR` and
//! `DBUS_SESSION_BUS_ADDRESS`, the [`SessionLocations`] the compositor was
//! told by its unit, never the variables of its own environment PAM set;
//! and of the compositor's own environment only [`PASSED`].
//!
//! The parent holds a pidfd of each component. It becomes readable when the
//! component ends, which wakes the compositor's loop, and the component is
//! waited for through it: no `SIGCHLD`, and no process ID that could name
//! another process once reused.
//!
//! This is the one place the compositor starts a program, under
//! CONTRIBUTING §15.16: one program, at one absolute path or the one the
//! command line names, no `PATH` lookup, no shell.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_journal::Priority;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::process::{ChildStatus, pidfd_send_signal, waitid_pidfd};
use atomos_syscall::spawn::{Descriptor, pidfd_spawn};
use atomos_syscall_process::process::{Signal, WaitIdOptions};
use atomos_wayland_protocols::role::ShellRole;

use super::backoff::{Backoff, Next};
use crate::session::SessionLocations;

/// Where the image installs the shell's program.
pub const PROGRAM: &str = atomos_programs::SHELL.path;

/// The variable GTK's connection is named in, as libwayland reads it.
pub const WAYLAND_SOCKET: &str = "WAYLAND_SOCKET";

/// The number GTK's connection is at in a component.
pub const WAYLAND_SOCKET_NUMBER: RawFd = 4;

/// The variable the private protocol's connection is named in.
pub const SHELL_SOCKET: &str = "ATOMOS_SHELL_SOCKET";

/// The number the private protocol's connection is at in a component: the
/// first after the standard streams, where `atomos-syscall`'s
/// `take_inherited` takes what a process inherited.
pub const SHELL_SOCKET_NUMBER: RawFd = 3;

/// The variables of the compositor's own environment a component is
/// handed, where the compositor has them: who and where the person is,
/// their language, where GLib finds data and schemas, the directories
/// `PATH` names for the apps a component launches, how the session's unit
/// has Mesa draw -- the software rasteriser it chose, and no shader cache
/// on disk, which its confinement hides the home for -- and the journal's
/// stream its standard error is, the compositor's, so that a component
/// says its entries by journald's native protocol as the compositor does
/// (decision 0256). The runtime directory and the session's bus are the
/// [`SessionLocations`]'.
pub const PASSED: [&str; 19] = [
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_MESSAGES",
    "LC_TIME",
    "LC_NUMERIC",
    "LC_COLLATE",
    "LC_CTYPE",
    "PATH",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "XDG_SESSION_TYPE",
    "GSETTINGS_SCHEMA_DIR",
    "GALLIUM_DRIVER",
    "JOURNAL_STREAM",
    "MESA_SHADER_CACHE_DISABLE",
];

/// The two variables naming the sockets' numbers, as [`SHELL_SOCKET`],
/// [`WAYLAND_SOCKET`], [`SHELL_SOCKET_NUMBER`] and
/// [`WAYLAND_SOCKET_NUMBER`] say.
const SOCKET_VARIABLES: [&CStr; 2] = [c"ATOMOS_SHELL_SOCKET=3", c"WAYLAND_SOCKET=4"];

/// A component just started, as the supervisor hands it on: its role, the
/// near ends of its two sockets -- the private protocol's first, then
/// GTK's -- each to be served as the role's client, and its pidfd, which
/// becomes readable when the component ends.
#[derive(Debug)]
pub struct Started {
    /// The component's role.
    pub role: ShellRole,
    /// The near ends: the private protocol's socket, then GTK's.
    pub sockets: [UnixStream; 2],
    /// The component's pidfd, shared with the supervisor, which waits for
    /// the component through it.
    pub process: Arc<OwnedFd>,
}

/// One component: its role, whose word is its program's argument, and its
/// process while it runs.
#[derive(Debug)]
struct Component {
    role: ShellRole,
    running: Option<Running>,
    backoff: Backoff,
    /// When it is to be started again, where it is.
    restart_at: Option<i64>,
    given_up: bool,
}

/// A component's process, by its pidfd, and when it started.
#[derive(Debug)]
struct Running {
    process: Arc<OwnedFd>,
    started_us: i64,
}

/// The components, each by its role, started from one program.
#[derive(Debug)]
pub struct Supervisor {
    program: PathBuf,
    /// The program's path as it is executed: empty, and so never found,
    /// for a path with a NUL, which no command line can give.
    executed: CString,
    /// The variables handed on, each `NAME=value`.
    environment: Vec<CString>,
    components: Vec<Component>,
    said: Vec<(Priority, String)>,
}

impl Supervisor {
    /// The components of `roles`, each started with its role's word
    /// ([`ShellRole::word`]) as its program's argument, from `program` with
    /// the variables of [`PASSED`] that `environment` has, and the
    /// session's `locations`. None runs until [`Self::start`].
    #[must_use]
    pub fn new(
        program: &Path,
        roles: &[ShellRole],
        environment: impl IntoIterator<Item = (OsString, OsString)>,
        locations: &SessionLocations,
    ) -> Self {
        let mut environment: BTreeMap<OsString, OsString> = environment
            .into_iter()
            .filter(|(name, _)| PASSED.iter().any(|passed| name.as_os_str() == *passed))
            .collect();
        environment.insert(
            "XDG_RUNTIME_DIR".into(),
            locations.runtime_directory.clone().into_os_string(),
        );
        if let Some(bus) = &locations.bus {
            environment.insert("DBUS_SESSION_BUS_ADDRESS".into(), bus.into());
        }
        let environment = environment
            .into_iter()
            .filter_map(|(name, value)| {
                CString::new([name.as_bytes(), b"=", value.as_bytes()].concat()).ok()
            })
            .collect();
        Self {
            program: program.to_owned(),
            executed: CString::new(program.as_os_str().as_bytes()).unwrap_or_default(),
            environment,
            components: roles
                .iter()
                .map(|&role| Component {
                    role,
                    running: None,
                    backoff: Backoff::default(),
                    restart_at: None,
                    given_up: false,
                })
                .collect(),
            said: Vec::new(),
        }
    }

    /// Starts every component, at `now_us`; `insert` is handed each one
    /// started.
    pub fn start(&mut self, now_us: i64, insert: &mut impl FnMut(Started)) {
        for index in 0..self.components.len() {
            self.launch(index, now_us, insert);
        }
    }

    /// Waits, at `now_us`, for every component that ended, and says when
    /// each starts again or that it was given up. Called when a pidfd
    /// [`Started`] handed on became readable.
    pub fn reap(&mut self, now_us: i64) {
        for component in &mut self.components {
            let Some(running) = &component.running else {
                continue;
            };
            // An error is ECHILD alone, where another waited for the child,
            // which nothing in the compositor does: it is read as running.
            let Ok(Some(status)) = waitid_pidfd(
                running.process.as_fd(),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
            ) else {
                continue;
            };
            let started_us = running.started_us;
            component.running = None;
            let ended = format!(
                "the shell's {} ended ({})",
                component.role.word(),
                how(status)
            );
            match component.backoff.ended(started_us, now_us) {
                Next::RestartAt(at) => {
                    component.restart_at = Some(at);
                    self.said.push((
                        Priority::Warning,
                        format!("{ended}; started again in {} ms", (at - now_us) / 1000),
                    ));
                }
                Next::GiveUp => {
                    component.given_up = true;
                    self.said.push((
                        Priority::Error,
                        format!("{ended}, its sixth end within a minute; it is not started again"),
                    ));
                }
            }
        }
    }

    /// The earliest time a component is to be started again.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        self.components
            .iter()
            .filter_map(|component| component.restart_at)
            .min()
    }

    /// Starts again, at `now_us`, every component whose time has come;
    /// `insert` is handed each one started.
    pub fn advance(&mut self, now_us: i64, insert: &mut impl FnMut(Started)) {
        for index in 0..self.components.len() {
            if self.components[index]
                .restart_at
                .is_some_and(|at| at <= now_us)
            {
                self.components[index].restart_at = None;
                self.launch(index, now_us, insert);
            }
        }
    }

    /// The roles given up: ended too often to be started again.
    #[must_use]
    pub fn given_up(&self) -> Vec<ShellRole> {
        self.components
            .iter()
            .filter(|component| component.given_up)
            .map(|component| component.role)
            .collect()
    }

    /// Ends every component that runs by `SIGKILL`, and waits for each: the
    /// compositor stops. A component already gone is no failure.
    pub fn stop(&mut self) {
        for component in &mut self.components {
            component.restart_at = None;
            if let Some(running) = component.running.take() {
                let _ = pidfd_send_signal(running.process.as_fd(), Signal::KILL);
                let _ =
                    retry_on_intr(|| waitid_pidfd(running.process.as_fd(), WaitIdOptions::EXITED));
            }
        }
    }

    /// The lines said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<(Priority, String)> {
        std::mem::take(&mut self.said)
    }

    /// Starts the component at `index`; says why where it cannot be, and
    /// counts that as an end, so that it is tried again with backoff.
    fn launch(&mut self, index: usize, now_us: i64, insert: &mut impl FnMut(Started)) {
        let started = self.spawn(index);
        let component = &mut self.components[index];
        match started {
            Ok((process, sockets)) => {
                self.said.push((
                    Priority::Info,
                    format!("started the shell's {}", component.role.word()),
                ));
                let process = Arc::new(process);
                component.running = Some(Running {
                    process: Arc::clone(&process),
                    started_us: now_us,
                });
                insert(Started {
                    role: component.role,
                    sockets,
                    process,
                });
            }
            Err(error) => {
                let next = component.backoff.ended(now_us, now_us);
                let again = match next {
                    Next::RestartAt(at) => {
                        component.restart_at = Some(at);
                        format!("tried again in {} ms", (at - now_us) / 1000)
                    }
                    Next::GiveUp => {
                        component.given_up = true;
                        "not tried again".to_owned()
                    }
                };
                self.said.push((
                    Priority::Error,
                    format!(
                        "the shell's {} could not be started from {}: {}; {again}",
                        component.role.word(),
                        self.program.display(),
                        atomos_error::said(&error)
                    ),
                ));
            }
        }
    }

    /// The component at `index`'s pidfd, and the near ends of its two
    /// sockets: the private protocol's, then GTK's. The far ends are the
    /// child's alone -- `pidfd_spawn` places them at their numbers in the
    /// child, and they are close-on-exec here, so that no other program
    /// started meanwhile inherits them -- and are closed here once it runs.
    #[expect(
        clippy::disallowed_methods,
        reason = "the shell's supervisor starts its components by pidfd_spawn (CONTRIBUTING.md \u{a7}3, \u{a7}15.16; ci/owners.tsv), and they inherit the compositor's standard output and error, which its unit reads; nothing is written to them here (CONTRIBUTING.md \u{a7}6b)"
    )]
    fn spawn(&self, index: usize) -> Result<(OwnedFd, [UnixStream; 2]), io::Error> {
        let (shell_near, shell_far) = UnixStream::pair()?;
        let (wayland_near, wayland_far) = UnixStream::pair()?;
        let null = File::open("/dev/null")?;
        let (output, error) = (io::stdout(), io::stderr());
        let argument = CString::new(self.components[index].role.word()).unwrap_or_default();
        let arguments = [self.executed.as_c_str(), argument.as_c_str()];
        let environment: Vec<&CStr> = self
            .environment
            .iter()
            .map(CString::as_c_str)
            .chain(SOCKET_VARIABLES)
            .collect();
        let descriptors = [
            Descriptor {
                source: null.as_fd(),
                number: 0,
            },
            Descriptor {
                source: output.as_fd(),
                number: 1,
            },
            Descriptor {
                source: error.as_fd(),
                number: 2,
            },
            Descriptor {
                source: shell_far.as_fd(),
                number: SHELL_SOCKET_NUMBER,
            },
            Descriptor {
                source: wayland_far.as_fd(),
                number: WAYLAND_SOCKET_NUMBER,
            },
        ];
        let process = pidfd_spawn(&self.executed, &arguments, &environment, &descriptors)?;
        Ok((process, [shell_near, wayland_near]))
    }
}

/// How a component ended, as its line says it.
fn how(status: ChildStatus) -> String {
    match status {
        ChildStatus::Exited(code) => format!("exit status: {code}"),
        ChildStatus::Killed(signal) => format!("signal: {}", signal.as_raw()),
        ChildStatus::Dumped(signal) => format!("signal: {}, core dumped", signal.as_raw()),
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;

    use super::{SHELL_SOCKET, SHELL_SOCKET_NUMBER, SOCKET_VARIABLES, WAYLAND_SOCKET};
    use super::{WAYLAND_SOCKET_NUMBER, how};

    #[test]
    fn each_end_is_said_as_the_kernel_reports_it() {
        assert_eq!(how(ChildStatus::Exited(3)), "exit status: 3");
        assert_eq!(how(ChildStatus::Killed(Signal::KILL)), "signal: 9");
        assert_eq!(
            how(ChildStatus::Dumped(Signal::from_raw(11))),
            "signal: 11, core dumped"
        );
    }

    #[test]
    fn the_variables_name_the_numbers_the_sockets_are_placed_at() {
        assert_eq!(
            SOCKET_VARIABLES.map(|variable| variable.to_string_lossy().into_owned()),
            [
                format!("{SHELL_SOCKET}={SHELL_SOCKET_NUMBER}"),
                format!("{WAYLAND_SOCKET}={WAYLAND_SOCKET_NUMBER}"),
            ]
        );
    }
}
