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

use atomos_console_model::status::{MAX_CMDLINE, MAX_STATUS, Process, Status};
use atomos_dbus::connection::Connection;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_syscall_process::bounded;
use atomos_systemd_client::anchor::UserInstance;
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

    /// The process `pid`, where it is still there, by the one bounded read
    /// (`atomos_syscall_process::bounded`): its status whole -- passed over
    /// where it is longer than [`MAX_STATUS`] --, and the beginning of its
    /// command line, [`MAX_CMDLINE`] bytes at most, which its title is
    /// cut from.
    fn process(&self, pid: u32) -> Option<Process> {
        let directory = self.processes.join(pid.to_string());
        let most = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX);
        let status = bounded::read_file(&directory.join("status"), most(MAX_STATUS)).ok()?;
        let cmdline = std::fs::File::open(directory.join("cmdline"))
            .and_then(|file| bounded::prefix(file, most(MAX_CMDLINE)))
            .ok()?;
        Process::read(&status, &cmdline).ok()
    }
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

/// What runs in the shell's unit `unit` of `to`, the anchored manager, as
/// `kernel` shows its processes: nothing where the unit is gone.
///
/// # Errors
///
/// [`manager::Error`] where the service manager could not be asked.
pub fn inspect(
    connection: &mut Connection,
    to: &UserInstance,
    kernel: &Kernel,
    unit: &str,
) -> Result<Inspection, manager::Error> {
    let Some(path) = manager::unit(connection, to, unit)? else {
        return Ok(Inspection::default());
    };
    let group = manager::property(connection, to, &path, &service::CONTROL_GROUP)?;
    let main = manager::property(connection, to, &path, &service::MAIN_PID)?;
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

#[cfg(test)]
mod tests {
    use atomos_console_model::status::Process;

    use super::Kernel;

    /// Verifies: REQ-FILE-11, M3.403. Technique: partition -- one process
    /// whose status names its users, its command line first a file, then a
    /// directory in the file's place, which opens and cannot be read.
    /// Oracle: specification -- a process is read by the one bounded read,
    /// and one whose command line cannot be read is passed over, never read
    /// without arguments.
    #[test]
    fn a_process_whose_command_line_cannot_be_read_is_passed_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let process = directory.path().join("7");
        std::fs::create_dir_all(&process).expect("the process's directory");
        std::fs::write(
            process.join("status"),
            "Name:\tsh\nUid:\t1000\t1000\t1000\t1000\n",
        )
        .expect("written");
        std::fs::write(process.join("cmdline"), "sh\0-c\0").expect("written");
        let kernel = Kernel {
            groups: directory.path().to_path_buf(),
            processes: directory.path().to_path_buf(),
        };
        assert_eq!(
            kernel.process(7),
            Some(Process {
                effective_user: 1000,
                arguments: vec!["sh".to_owned(), "-c".to_owned()],
            })
        );
        std::fs::remove_file(process.join("cmdline")).expect("removed");
        std::fs::create_dir(process.join("cmdline")).expect("a directory in its place");
        assert_eq!(kernel.process(7), None);
    }
}
