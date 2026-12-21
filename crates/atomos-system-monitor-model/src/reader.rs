// SPDX-License-Identifier: GPL-3.0-or-later

//! The one place the System Monitor reads the kernel: the files under
//! `/proc` a [`Sample`] is made of, the devices under `/sys` that tell a
//! physical interface and a whole disk, the accounts in `/etc/passwd`, the
//! mount table and each file system's usage, and the signal sent -- every
//! call through `atomos-syscall`.
//!
//! Everything is read relative to a descriptor: of the root (`/` on a
//! machine, a directory a test lays out as one), of its `proc`, and of a
//! process's own directory, which is opened before its files are read, so
//! that every file of a process is the same process's: once it ends, a
//! read through its directory fails with `ESRCH`, even when its ID has
//! been given to another meanwhile. A process that ended while it was read
//! is passed over -- it is no longer there to show -- and so is a file
//! that vanished with it; so is a process the kernel refuses to show
//! (`EACCES`, `EPERM`): another user's, where `/proc` is mounted with
//! `hidepid=noaccess`, or one a security module hides -- the rest of the
//! machine is still read.
//!
//! The mount table is the calling process's own, read by `atomos-mounts`
//! (§5d rule 28), whatever the root.
//!
//! ## Bounds (the desktop's rulebook, R4.6)
//!
//! - A process's files are read up to [`PROCESS_FILE`] bytes: its `stat`,
//!   `statm`, `status` and `io` are each under two kibibytes. Its command
//!   line, which a process may make as long as its arguments' limit
//!   (megabytes), is cut there: a person reads and searches its beginning.
//! - The machine's files are read up to [`SYSTEM_FILE`] bytes, and one
//!   longer is refused rather than cut: `/proc/stat` grows by a line a
//!   processor and a count an interrupt, and is some hundred kibibytes on
//!   the largest machines Linux runs on.
//! - At most [`PROCESSES`] processes are read, the lowest IDs first, and
//!   the sample says how many more there were ([`Sample::omitted`]).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_syscall::fs::{AtFlags, Dir, Mode, OFlags};
use atomos_syscall_process::Errno;

use crate::accounts::{self, Accounts};
use crate::file_systems::{self, FileSystem, Usage};
use crate::proc::{
    self, cmdline, cpu, diskstats, io, meminfo, net_dev, stat, statm, status, uptime,
};
use crate::sample::{FileSystems, ProcessSample, Sample, Source};
use crate::signal::{self, Action, Target};

/// The most bytes read of a process's file.
pub const PROCESS_FILE: usize = 64 * 1024;

/// The most bytes read of one of the machine's files.
pub const SYSTEM_FILE: usize = 4 * 1024 * 1024;

/// The most processes a sample reads: twice the 32,768 IDs Linux gave by
/// default before `pid_max` grew, and more than a desktop or a server runs
/// unless something forks without end -- which a person sees in the
/// processes shown and the count of those left out, while the sample stays
/// bounded in time and memory.
pub const PROCESSES: usize = 65_536;

/// Why the machine could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory could not be opened or read.
    #[error("{} cannot be read", path.display())]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What the kernel answered.
        source: Errno,
    },
    /// A file is not what the kernel writes there.
    #[error("{} is not as the kernel writes it", path.display())]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        source: proc::Error,
    },
    /// One of the machine's files is longer than [`SYSTEM_FILE`].
    #[error("{} is longer than {limit} bytes", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The bound.
        limit: usize,
    },
    /// The mount table could not be read.
    #[error("the mount table cannot be read")]
    Mounts {
        /// Why not.
        source: atomos_mounts::Error,
    },
}

/// The kernel, read.
#[derive(Debug)]
pub struct Reader {
    root: PathBuf,
    directory: OwnedFd,
    proc: OwnedFd,
    own_uid: u32,
    accounts: Accounts,
}

/// How a directory is opened.
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// How a file is opened.
const FILE: OFlags = OFlags::RDONLY.union(OFlags::CLOEXEC);

impl Reader {
    /// The kernel under `root`: `/` on a machine.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where `root`, its `proc` or its `etc/passwd`
    /// cannot be opened, [`Error::TooLarge`] where the accounts are beyond
    /// the bound.
    pub fn open(root: &Path) -> Result<Self, Error> {
        let unreadable = |path: PathBuf| move |source| Error::Unreadable { path, source };
        let directory = atomos_syscall::fs::open(root, DIRECTORY, Mode::empty())
            .map_err(unreadable(root.to_path_buf()))?;
        let proc = atomos_syscall::fs::openat(&directory, "proc", DIRECTORY, Mode::empty())
            .map_err(unreadable(root.join("proc")))?;
        let mut reader = Self {
            root: root.to_path_buf(),
            directory,
            proc,
            own_uid: atomos_syscall::process::getuid().as_raw(),
            accounts: Accounts::default(),
        };
        reader.accounts = reader.read_accounts()?;
        Ok(reader)
    }

    /// The accounts in `etc/passwd`.
    fn read_accounts(&self) -> Result<Accounts, Error> {
        let path = "etc/passwd";
        let written = self.system_file(self.directory.as_fd(), path, path)?;
        Ok(accounts::read(&written))
    }

    /// The bytes of `name` in `directory`, which `shown` names under the
    /// root, read whole.
    fn system_file(
        &self,
        directory: BorrowedFd<'_>,
        name: &str,
        shown: &str,
    ) -> Result<Vec<u8>, Error> {
        let path = || self.root.join(shown);
        let file =
            atomos_syscall::fs::openat(directory, name, FILE, Mode::empty()).map_err(|source| {
                Error::Unreadable {
                    path: path(),
                    source,
                }
            })?;
        let (bytes, cut) = whole(&file, SYSTEM_FILE).map_err(|source| Error::Unreadable {
            path: path(),
            source,
        })?;
        if cut {
            return Err(Error::TooLarge {
                path: path(),
                limit: SYSTEM_FILE,
            });
        }
        Ok(bytes)
    }

    /// `/proc/<name>` read and handed to `read`.
    fn proc_file<T>(
        &self,
        name: &str,
        read: fn(&[u8]) -> Result<T, proc::Error>,
    ) -> Result<T, Error> {
        let shown = format!("proc/{name}");
        let bytes = self.system_file(self.proc.as_fd(), name, &shown)?;
        read(&bytes).map_err(|source| Error::Malformed {
            path: self.root.join(shown),
            source,
        })
    }

    /// Whether `path` under the root names something.
    fn exists(&self, path: &str) -> bool {
        atomos_syscall::fs::statat(&self.directory, path, AtFlags::empty()).is_ok()
    }

    /// The processes, in the order of their IDs, and how many were left
    /// out beyond [`PROCESSES`].
    fn processes(&self) -> Result<(Vec<ProcessSample>, usize), Error> {
        let unreadable = |source| Error::Unreadable {
            path: self.root.join("proc"),
            source,
        };
        let mut pids = Vec::new();
        for entry in Dir::read_from(&self.proc).map_err(unreadable)? {
            let entry = entry.map_err(unreadable)?;
            if let Some(pid) = proc::number::<u32>(entry.file_name().to_bytes()) {
                pids.push(pid);
            }
        }
        pids.sort_unstable();
        let omitted = pids.len().saturating_sub(PROCESSES);
        pids.truncate(PROCESSES);
        let mut processes = Vec::with_capacity(pids.len());
        for pid in pids {
            if let Some(process) = self.process(pid)? {
                processes.push(process);
            }
        }
        Ok((processes, omitted))
    }

    /// The process `pid`, or nothing where it ended while it was read or
    /// the kernel does not show it.
    fn process(&self, pid: u32) -> Result<Option<ProcessSample>, Error> {
        let path = |name: &str| self.root.join(format!("proc/{pid}/{name}"));
        let directory =
            match atomos_syscall::fs::openat(&self.proc, pid.to_string(), DIRECTORY, Mode::empty())
            {
                Ok(directory) => directory,
                Err(errno) if passed_over(errno) => return Ok(None),
                Err(source) => {
                    return Err(Error::Unreadable {
                        path: path(""),
                        source,
                    });
                }
            };
        let read = |name: &str| match file_of(directory.as_fd(), name) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(errno) if passed_over(errno) => Ok(None),
            Err(source) => Err(Error::Unreadable {
                path: path(name),
                source,
            }),
        };
        let malformed = |name: &str| {
            let path = path(name);
            move |source| Error::Malformed { path, source }
        };
        let (Some(stat), Some(statm), Some(status), Some(cmdline)) = (
            read("stat")?,
            read("statm")?,
            read("status")?,
            read("cmdline")?,
        ) else {
            return Ok(None);
        };
        // What a process read and wrote is the kernel's to refuse -- to
        // another user's reader (`EACCES`), on a kernel without I/O
        // accounting (`ENOENT`), once the process has ended (`ESRCH`) --
        // and the row then has none.
        let io = file_of(directory.as_fd(), "io")
            .ok()
            .map(|bytes| io::read(&bytes))
            .transpose()
            .map_err(malformed("io"))?;
        let statm = statm::read(&statm).map_err(malformed("statm"))?;
        let page = page_size();
        Ok(Some(ProcessSample {
            stat: stat::read(&stat).map_err(malformed("stat"))?,
            uid: status::read(&status).map_err(malformed("status"))?.real_uid,
            resident: statm.resident_pages.saturating_mul(page),
            shared: statm.shared_pages.saturating_mul(page),
            io,
            arguments: cmdline::arguments(&cmdline),
        }))
    }
}

impl Source for Reader {
    fn sample(&mut self, processes: bool) -> Result<Sample, Error> {
        // The processes first, then the machine's times: the order is the
        // same in every sample, so a process's share and the machine's
        // span one interval alike.
        let (processes, omitted) = if processes {
            let read = self.processes()?;
            self.accounts = self.read_accounts()?;
            read
        } else {
            (Vec::new(), 0)
        };
        let uptime = self.proc_file("uptime", uptime::read)?;
        let cpus = self.proc_file("stat", cpu::read)?;
        let memory = self.proc_file("meminfo", meminfo::read)?;
        let interfaces = self
            .proc_file("net/dev", net_dev::read)?
            .into_iter()
            .filter(|interface| self.exists(&format!("sys/class/net/{}/device", interface.name)))
            .collect();
        let disks = self
            .proc_file("diskstats", diskstats::read)?
            .into_iter()
            .filter(|disk| {
                self.exists(&format!("sys/block/{}/device", disk.name.replace('/', "!")))
            })
            .collect();
        Ok(Sample {
            uptime,
            cpus,
            memory,
            interfaces,
            disks,
            processes,
            omitted,
        })
    }

    fn mounts(&self) -> Arc<dyn FileSystems> {
        Arc::new(Mounted)
    }

    fn send(&self, target: &Target, action: Action) -> Result<(), signal::Error> {
        signal::deliver(&self.proc, target, action, self.own_uid)
    }

    fn own_uid(&self) -> u32 {
        self.own_uid
    }

    fn accounts(&self) -> &Accounts {
        &self.accounts
    }
}

/// Whether the kernel's answer passes a process over: it has ended -- its
/// directory or a file in it gone (`ENOENT`), or a read through its
/// directory after it ended (`ESRCH`) -- or it is not to be shown to this
/// reader (`EACCES`, `EPERM`).
const fn passed_over(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::NOENT | Errno::SRCH | Errno::ACCESS | Errno::PERM
    )
}

/// The size of a page, which `statm` counts in: the C library's, which
/// Linux has always given; a page of four kibibytes where it would not.
fn page_size() -> u64 {
    atomos_syscall::system::page_size()
        .ok()
        .and_then(|size| u64::try_from(size).ok())
        .unwrap_or(4096)
}

/// A process's file `name` in its directory, up to [`PROCESS_FILE`] bytes.
fn file_of(directory: BorrowedFd<'_>, name: &str) -> Result<Vec<u8>, Errno> {
    let file = atomos_syscall::fs::openat(directory, name, FILE, Mode::empty())?;
    whole(&file, PROCESS_FILE).map(|(bytes, _)| bytes)
}

/// The file `name` of the process `pid`, through `proc`, a descriptor of
/// `/proc`: what [`signal`] reads a process's start again from.
pub(crate) fn process_file(proc: BorrowedFd<'_>, pid: u32, name: &str) -> Result<Vec<u8>, Errno> {
    let directory = atomos_syscall::fs::openat(proc, pid.to_string(), DIRECTORY, Mode::empty())?;
    file_of(directory.as_fd(), name)
}

/// What `file` holds from where it is to its end, at most `limit` bytes,
/// and whether there was more.
fn whole(file: impl AsFd, limit: usize) -> Result<(Vec<u8>, bool), Errno> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let read = atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::io::read(file.as_fd(), &mut buffer)
        })?;
        if read == 0 {
            return Ok((bytes, false));
        }
        let room = limit - bytes.len();
        if read > room {
            bytes.extend_from_slice(&buffer[..room]);
            return Ok((bytes, true));
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
}

/// The file systems mounted on the machine: the kernel's mount table
/// (`atomos-mounts`), each file system's usage by `statvfs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Mounted;

impl FileSystems for Mounted {
    fn file_systems(&self) -> Result<Vec<FileSystem>, Error> {
        let mounts = atomos_mounts::table().map_err(|source| Error::Mounts { source })?;
        Ok(file_systems::listed(&mounts, |point| {
            atomos_syscall::fs::statvfs(point).ok().map(|usage| Usage {
                block: usage.f_frsize,
                blocks: usage.f_blocks,
                free: usage.f_bfree,
                available: usage.f_bavail,
            })
        }))
    }
}
