// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-watcher.c`, `src/kgx-train.c`; ported to Rust, the processes of
//! the shell's own unit read when asked, never every process polled.
//!
//! What runs in a shell's unit: the processes of its control group, each
//! read from what the kernel says of it, the status they give the terminal
//! (`atomos_console_model::status`), and the commands that run beside the
//! shell, which the Console names before a close ends them.
//!
//! The unit's control group holds exactly the shell's session: the shell,
//! what it runs in the foreground and in the background, and what outlived
//! it -- not the Console, and no other tab's. A process that ends while it
//! is read is passed over.

use std::path::{Component, Path, PathBuf};

use atomos_console_model::status::{MAX_ARGUMENTS, MAX_STATUS, Process, Status};
use atomos_dbus::connection::Connection;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_systemd_client::service;

use crate::manager;

/// The most processes of one shell read: more than any session has, few
/// enough that a fork bomb in a tab costs the service a bounded read.
pub const MAX_PROCESSES: usize = 4096;

/// Where the kernel's files are read: the control groups and the
/// processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kernel {
    /// The unified control group hierarchy, `/sys/fs/cgroup`.
    pub groups: PathBuf,
    /// The processes, `/proc`.
    pub processes: PathBuf,
}

impl Default for Kernel {
    fn default() -> Self {
        Self {
            groups: PathBuf::from("/sys/fs/cgroup"),
            processes: PathBuf::from("/proc"),
        }
    }
}

impl Kernel {
    /// The processes in the control group `group`, a path from the
    /// hierarchy's root as systemd names it (`ControlGroup`), each with its
    /// number: none where it is no absolute path below the root, or has no
    /// processes.
    #[must_use]
    pub fn processes(&self, group: &str) -> Vec<(u32, Process)> {
        let group = Path::new(group);
        let below = group.is_absolute()
            && group
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
        let listed = below
            .then(|| {
                std::fs::read_to_string(
                    self.groups
                        .join(group.strip_prefix("/").unwrap_or(group))
                        .join("cgroup.procs"),
                )
                .ok()
            })
            .flatten()
            .unwrap_or_default();
        listed
            .lines()
            .take(MAX_PROCESSES)
            .filter_map(|pid| pid.parse::<u32>().ok())
            .filter_map(|pid| self.process(pid).map(|process| (pid, process)))
            .collect()
    }

    /// The process `pid`, where it is still there.
    fn process(&self, pid: u32) -> Option<Process> {
        let directory = self.processes.join(pid.to_string());
        let status = bounded(&directory.join("status"), MAX_STATUS + 1)?;
        let cmdline = bounded(&directory.join("cmdline"), MAX_ARGUMENTS)?;
        Process::read(&status, &cmdline).ok()
    }
}

/// At most `limit` bytes of the file at `path`.
fn bounded(path: &Path, limit: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(u64::try_from(limit).unwrap_or(u64::MAX))
                .read_to_end(&mut bytes)
        })
        .ok()?;
    Some(bytes)
}

/// What runs in a shell's unit: the status its processes give, and the
/// titles of the commands that run beside the shell -- every process but
/// the unit's main one -- which closing the tab would end.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inspection {
    /// The status.
    pub status: Status,
    /// The commands running beside the shell.
    pub running: Vec<String>,
}

impl Inspection {
    /// The inspection as a reply carries it: `(u status, as running)`.
    ///
    /// # Errors
    ///
    /// Never: an array of strings is always of its type.
    pub fn reply(self) -> Result<Vec<Value>, atomos_dbus::value::Error> {
        let running = Array::new(
            Type::String,
            self.running.into_iter().map(Value::from).collect(),
        )?;
        Ok(vec![self.status.bits().into(), Value::Array(running)])
    }
}

/// What runs in the shell's unit `unit`, as `kernel` shows its processes:
/// nothing where the unit is gone.
///
/// # Errors
///
/// [`manager::Error`] where the service manager could not be asked.
pub fn inspect(
    connection: &mut Connection,
    kernel: &Kernel,
    unit: &str,
) -> Result<Inspection, manager::Error> {
    let Some(path) = manager::unit(connection, unit)? else {
        return Ok(Inspection::default());
    };
    let group = manager::property(connection, &path, &service::CONTROL_GROUP)?;
    let main = manager::property(connection, &path, &service::MAIN_PID)?;
    let processes = kernel.processes(&group);
    Ok(Inspection {
        status: Status::of(processes.iter().map(|(_, process)| process)),
        running: processes
            .iter()
            .filter(|(pid, _)| *pid != main)
            .filter_map(|(_, process)| process.title())
            .collect(),
    })
}
