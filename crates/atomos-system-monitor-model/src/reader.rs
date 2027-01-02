// SPDX-License-Identifier: GPL-3.0-or-later

//! The one place the System Monitor reads the kernel: the files under
//! `/proc` a [`Sample`] is made of, a process's properties, memory maps and
//! open files, the devices under `/sys` that tell a
//! physical interface and a whole disk, the accounts in `/etc/passwd`, the
//! mount table and each file system's usage, and the signal sent -- every
//! call through `atomos-syscall`.
//!
//! Everything is read relative to a descriptor: of the root (`/` on a
//! machine, a directory a test lays out as one), of its `proc`, and of a
//! process's own directory, which is opened before its files are read, so
//! that every file of a process is the same process's: once it ends, a
//! file opened through its directory, and one opened before and read
//! after, fails with `ESRCH`, even when its ID has been given to another
//! meanwhile (measured on Linux 6.12). A process that ended while it was read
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
//! - A process's memory maps are read up to [`MEMORY_MAPS_FILE`] bytes,
//!   and more is refused rather than cut: a browser's thousands of maps
//!   are a few mebibytes.
//! - At most [`DESCRIPTORS`] open files are listed, the lowest descriptors
//!   first; a socket table beyond [`SYSTEM_FILE`] is not read, and its
//!   sockets are listed as of an unknown type.
//!
//! ## One process, as the list showed it
//!
//! A process's properties, memory maps and open files are read for the
//! process a person chose: its directory is opened by its ID and its start
//! read again through it, and a start that is not the one the list showed
//! is [`Error::Gone`] -- the ID names another process now -- as a signal is
//! refused ([`crate::signal`]); the files are read through that same
//! directory. What the kernel does not show this reader -- another user's
//! maps and descriptors -- is [`Error::Refused`].

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_syscall::fs::{AtFlags, Dir, Mode, OFlags};
use atomos_syscall::malformed::{Malformed, Unreadable};
use atomos_syscall_process::Errno;

use crate::accounts::{self, Accounts};
use crate::file_systems::{self, FileSystem, Usage};
use crate::open_files::{self, OpenFile};
use crate::proc::maps::{self, Map};
use crate::proc::{
    self, cgroup, cmdline, cpu, diskstats, inet, io, net_dev, stat, statm, unix, uptime,
};
use crate::sample::{
    Details, Extra, Extras, FileSystems, Found, ProcessFiles, ProcessSample, Sample, Source, Wanted,
};
use crate::signal::{self, Action, Target};

/// The most bytes read of a process's file.
pub const PROCESS_FILE: usize = 64 * 1024;

/// The most bytes read of one of the machine's files.
pub const SYSTEM_FILE: usize = 4 * 1024 * 1024;

/// The most processes a sample reads: twice the 32,768 IDs Linux gave by
/// default before `pid_max` grew, and more than any machine runs unless
/// something forks without end -- which a person sees in the processes shown
/// and the count of those left out, while the sample stays bounded in time and
/// memory.
pub const PROCESSES: usize = 65_536;

/// The most bytes read of a process's memory maps.
pub const MEMORY_MAPS_FILE: usize = 32 * 1024 * 1024;

/// The most open files of a process listed: the number of descriptors a
/// process may hold by default (`ulimit -Hn`, systemd's 524,288) is far
/// beyond what a person reads, and more than this is a leak to see, not
/// to list whole.
pub const DESCRIPTORS: usize = 65_536;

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
    /// A directory's entries are not what the kernel writes: records of
    /// getdents64(2).
    #[error("the entries of {} are not as the kernel writes them", path.display())]
    Entries {
        /// The directory.
        path: PathBuf,
        /// What is wrong with them.
        source: Malformed,
    },
    /// One of the machine's files is longer than [`SYSTEM_FILE`].
    #[error("{} is longer than {limit} bytes", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The bound.
        limit: usize,
    },
    /// The machine's memory could not be read, as the hardware library
    /// reads it ([`atomos_hardware::usage`], [`atomos_hardware::installed`]).
    #[error("the machine's memory cannot be read")]
    Memory(#[from] atomos_hardware::usage::Error),
    /// The mount table could not be read.
    #[error("the mount table cannot be read")]
    Mounts {
        /// Why not.
        source: atomos_mounts::Error,
    },
    /// The process has ended, or its ID now names another.
    #[error("the process {pid} has ended")]
    Gone {
        /// Its ID.
        pid: u32,
    },
    /// The kernel does not show this reader what was asked of the process:
    /// another user's.
    #[error("the process {pid} is not shown to this reader")]
    Refused {
        /// Its ID.
        pid: u32,
    },
}

/// The kernel, read.
#[derive(Debug)]
pub struct Reader {
    root: PathBuf,
    /// The memory installed, read once: no module comes or goes while the
    /// machine runs.
    installed: Option<u64>,
    /// The firmware's word on the memory installed, there and not read:
    /// the memory is then said as what the system can use.
    installed_unread: Option<atomos_hardware::inventory::Unread>,
    directory: OwnedFd,
    proc: OwnedFd,
    own_uid: u32,
    accounts: Accounts,
    process_directories: Arc<ProcessDirectories>,
}

/// One process's own files, read through its directory under `/proc` for
/// the process a person chose, outside the reader's lock
/// ([`Source::process_files`]).
#[derive(Debug)]
pub struct ProcessDirectories {
    root: PathBuf,
    proc: OwnedFd,
}

/// How a directory is opened.
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::empty());

/// How a file is opened.
const FILE: OFlags = OFlags::RDONLY.union(OFlags::empty());

impl Reader {
    /// The kernel under `root`: `/` on a machine.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where `root`, its `proc` or its `etc/passwd`
    /// cannot be opened, [`Error::TooLarge`] where the accounts are beyond
    /// the bound. The firmware's word on the memory installed that is there
    /// and does not read stops nothing: it is kept to be said
    /// ([`Reader::installed_unread`]), and the memory is said as what the
    /// system can use.
    pub fn open(root: &Path) -> Result<Self, Error> {
        let unreadable = |path: PathBuf| move |source| Error::Unreadable { path, source };
        let directory = atomos_syscall::fs::open(root, DIRECTORY, Mode::empty())
            .map_err(unreadable(root.to_path_buf()))?;
        let open_proc = || {
            atomos_syscall::fs::openat(&directory, "proc", DIRECTORY, Mode::empty())
                .map_err(unreadable(root.join("proc")))
        };
        let proc = open_proc()?;
        let process_directories = Arc::new(ProcessDirectories {
            root: root.to_path_buf(),
            proc: open_proc()?,
        });
        let (installed, installed_unread) = match atomos_hardware::installed::read(root) {
            Ok(installed) => (installed, None),
            Err(unread) => (None, Some(unread)),
        };
        let mut reader = Self {
            root: root.to_path_buf(),
            installed,
            installed_unread,
            directory,
            proc,
            own_uid: atomos_syscall::process::getuid().as_raw(),
            accounts: Accounts::default(),
            process_directories,
        };
        reader.accounts = reader.read_accounts()?;
        Ok(reader)
    }

    /// The firmware's word on the memory installed where it is there and
    /// did not read as the reader opened: the memory is said as what the
    /// system can use, and the program says why.
    #[must_use]
    pub const fn installed_unread(&self) -> Option<&atomos_hardware::inventory::Unread> {
        self.installed_unread.as_ref()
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
    fn processes(&self, extras: Extras) -> Result<(Vec<ProcessSample>, usize), Error> {
        let listing = self.root.join("proc");
        let (pids, omitted) = numbered(self.proc.as_fd(), PROCESSES).map_err(|error| {
            entry_error(error, listing.clone(), |source| Error::Unreadable {
                path: listing.clone(),
                source,
            })
        })?;
        let mut processes = Vec::with_capacity(pids.len());
        for pid in pids {
            if let Some(process) = self.process(pid, extras)? {
                processes.push(process);
            }
        }
        Ok((processes, omitted))
    }

    /// The process `pid`, its `extras` too, or nothing where it ended while
    /// it was read or the kernel does not show it.
    fn process(&self, pid: u32, extras: Extras) -> Result<Option<ProcessSample>, Error> {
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
            uid: atomos_peer::status::read(&status)
                .map_err(proc::Error::from)
                .map_err(malformed("status"))?
                .real,
            // A kernel's thread has no memory of its own.
            private: atomos_peer::status::private(&status)
                .map_err(proc::Error::from)
                .map_err(malformed("status"))?
                .unwrap_or(0),
            virtual_size: statm.size_pages.saturating_mul(page),
            resident: statm.resident_pages.saturating_mul(page),
            shared: statm.shared_pages.saturating_mul(page),
            io,
            arguments: cmdline::arguments(&cmdline),
            extras: found(directory.as_fd(), extras),
        }))
    }
}

impl ProcessDirectories {
    /// The directory of `target`, opened by its ID, its start read again
    /// through it and held to the target's.
    fn directory_of(&self, target: &Target) -> Result<OwnedFd, Error> {
        let pid = target.pid;
        let directory =
            atomos_syscall::fs::openat(&self.proc, pid.to_string(), DIRECTORY, Mode::empty())
                .map_err(|errno| self.refusal(pid, "", errno))?;
        let written =
            file_of(directory.as_fd(), "stat").map_err(|errno| self.refusal(pid, "stat", errno))?;
        let now = stat::read(&written).map_err(|source| Error::Malformed {
            path: self.root.join(format!("proc/{pid}/stat")),
            source,
        })?;
        if now.start_ticks != target.start_ticks {
            return Err(Error::Gone { pid });
        }
        Ok(directory)
    }

    /// The kernel's answer for the file `name` of the process `pid` as why
    /// it was not read.
    fn refusal(&self, pid: u32, name: &str, errno: Errno) -> Error {
        match errno {
            Errno::NOENT | Errno::SRCH => Error::Gone { pid },
            Errno::ACCESS | Errno::PERM => Error::Refused { pid },
            source => Error::Unreadable {
                path: self.root.join(format!("proc/{pid}/{name}")),
                source,
            },
        }
    }
}

/// What the files `extras` names say of the process of `directory`, each
/// none where the kernel did not show it or it says nothing.
fn found(directory: BorrowedFd<'_>, extras: Extras) -> Found {
    let text = |name: &str| {
        file_of(directory, name).ok().map(|bytes| {
            let end = bytes
                .iter()
                .rposition(|byte| *byte != 0 && !byte.is_ascii_whitespace())
                .map_or(0, |at| at + 1);
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        })
    };
    let wanted = |extra: Extra| extras.contains(extra);
    Found {
        writable: wanted(Extra::Writable)
            .then(|| file_of(directory, "smaps_rollup").ok())
            .flatten()
            .and_then(|bytes| maps::read(&bytes).ok())
            .map(|maps| maps::writable(&maps)),
        security_context: wanted(Extra::SecurityContext)
            .then(|| text("attr/current"))
            .flatten()
            .filter(|label| !label.is_empty()),
        waiting_channel: wanted(Extra::WaitingChannel)
            .then(|| text("wchan"))
            .flatten()
            .filter(|channel| !channel.is_empty() && channel != "0"),
        control_group: wanted(Extra::ControlGroup)
            .then(|| file_of(directory, "cgroup").ok())
            .flatten()
            .map(|bytes| cgroup::name(&bytes))
            .filter(|name| !name.is_empty()),
    }
}

/// The entries of `directory` named by a number -- the processes of
/// `/proc`, the descriptors of a process's `fd` -- the lowest first and at
/// most `bound` of them, and how many more there were.
fn numbered(directory: BorrowedFd<'_>, bound: usize) -> Result<(Vec<u32>, usize), Unreadable> {
    let mut numbers = Vec::new();
    for entry in Dir::read_from(directory)? {
        if let Some(number) = proc::number::<u32>(entry?.file_name().to_bytes()) {
            numbers.push(number);
        }
    }
    numbers.sort_unstable();
    let omitted = numbers.len().saturating_sub(bound);
    numbers.truncate(bound);
    Ok((numbers, omitted))
}

/// Each of `numbers` with its link in `descriptors` -- a process's `fd` --
/// as `readlinkat` reads it. The process goes on while it is read: a
/// descriptor it closed since the listing is left out (`ENOENT`), and the
/// rest are read all the same.
fn descriptor_links(
    descriptors: BorrowedFd<'_>,
    numbers: &[u32],
) -> Result<Vec<(u32, Vec<u8>)>, Errno> {
    let mut links = Vec::with_capacity(numbers.len());
    for &number in numbers {
        match atomos_syscall::fs::readlinkat(descriptors, number.to_string()) {
            Ok(link) => links.push((number, link.into_os_string().into_vec())),
            Err(Errno::NOENT) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(links)
}

/// The socket tables `name` of the process of `directory` -- its network
/// namespace's -- read by `read`; none where one cannot be read whole.
fn table<T>(
    directory: BorrowedFd<'_>,
    name: &str,
    read: fn(&[u8]) -> Result<Vec<T>, proc::Error>,
) -> Vec<T> {
    atomos_syscall::fs::openat(directory, name, FILE, Mode::empty())
        .and_then(|file| whole(&file, SYSTEM_FILE))
        .ok()
        .filter(|(_, cut)| !cut)
        .and_then(|(bytes, _)| read(&bytes).ok())
        .unwrap_or_default()
}

impl Source for Reader {
    fn sample(&mut self, wanted: &Wanted) -> Result<Sample, Error> {
        // The processes first, then the machine's times: the order is the
        // same in every sample, so a process's share and the machine's
        // span one interval alike.
        let (processes, omitted) = if wanted.processes {
            let read = self.processes(wanted.extras)?;
            self.accounts = self.read_accounts()?;
            read
        } else {
            (Vec::new(), 0)
        };
        let uptime = self.proc_file("uptime", uptime::read)?;
        let cpus = self.proc_file("stat", cpu::read)?;
        let memory = atomos_hardware::usage::read(&self.root, self.installed)?;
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

    fn process_files(&self) -> Arc<dyn ProcessFiles> {
        Arc::clone(&self.process_directories) as Arc<dyn ProcessFiles>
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

impl ProcessFiles for ProcessDirectories {
    fn details(&self, target: &Target) -> Result<Details, Error> {
        let directory = self.directory_of(target)?;
        Ok(Details {
            found: found(directory.as_fd(), Extras::ALL),
        })
    }

    fn memory_maps(&self, target: &Target) -> Result<Vec<Map>, Error> {
        let pid = target.pid;
        let directory = self.directory_of(target)?;
        let file = atomos_syscall::fs::openat(&directory, "smaps", FILE, Mode::empty())
            .map_err(|errno| self.refusal(pid, "smaps", errno))?;
        let (bytes, cut) =
            whole(&file, MEMORY_MAPS_FILE).map_err(|errno| self.refusal(pid, "smaps", errno))?;
        let path = || self.root.join(format!("proc/{pid}/smaps"));
        if cut {
            return Err(Error::TooLarge {
                path: path(),
                limit: MEMORY_MAPS_FILE,
            });
        }
        maps::read(&bytes).map_err(|source| Error::Malformed {
            path: path(),
            source,
        })
    }

    fn open_files(&self, target: &Target) -> Result<Vec<OpenFile>, Error> {
        let pid = target.pid;
        let directory = self.directory_of(target)?;
        let refused = |errno| self.refusal(pid, "fd", errno);
        let descriptors = atomos_syscall::fs::openat(&directory, "fd", DIRECTORY, Mode::empty())
            .map_err(refused)?;
        let listing = self.root.join(format!("proc/{pid}/fd"));
        let (numbers, _) = entries(numbered(descriptors.as_fd(), DESCRIPTORS), listing, refused)?;
        let links = descriptor_links(descriptors.as_fd(), &numbers).map_err(refused)?;
        let sockets = links.iter().any(|(_, link)| link.starts_with(b"socket:["));
        let (inet, local) = if sockets {
            let mut inet = Vec::new();
            for name in ["net/tcp", "net/tcp6", "net/udp", "net/udp6"] {
                inet.extend(table(directory.as_fd(), name, inet::read));
            }
            (inet, table(directory.as_fd(), "net/unix", unix::read))
        } else {
            (Vec::new(), Vec::new())
        };
        Ok(open_files::described(links, &inet, &local))
    }
}

/// Whether the kernel's answer passes a process over: it has ended -- its
/// directory or a file in it gone (`ENOENT`), or a file opened through
/// its directory, or opened before and read, after it ended (`ESRCH`) --
/// or it is not to be shown to this reader (`EACCES`, `EPERM`).
const fn passed_over(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::NOENT | Errno::SRCH | Errno::ACCESS | Errno::PERM
    )
}

/// The size of a page, which `statm` counts in: the C library's, which
/// Linux has always given; a page of four kibibytes where it would not.
fn page_size() -> u64 {
    atomos_syscall_process::memory::page_size()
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
    fn file_systems(&self, all: bool) -> Result<Vec<FileSystem>, Error> {
        let mounts = atomos_mounts::table().map_err(|source| Error::Mounts { source })?;
        Ok(file_systems::listed(&mounts, all, |point| {
            atomos_syscall::fs::statvfs(point).ok().map(|usage| Usage {
                block: usage.f_frsize,
                blocks: usage.f_blocks,
                free: usage.f_bfree,
                available: usage.f_bavail,
            })
        }))
    }
}

/// A directory's entry that could not be read: the kernel's refusal as
/// `refused` makes it, and bytes that are no records of getdents64(2) as
/// [`Error::Entries`] of the directory `path`.
fn entry_error(error: Unreadable, path: PathBuf, refused: impl FnOnce(Errno) -> Error) -> Error {
    match error {
        Unreadable::Kernel(errno) => refused(errno),
        Unreadable::Malformed(source) => Error::Entries { path, source },
    }
}

/// What the listing at `path` read: what it holds, or why not, as
/// [`entry_error`] says it.
fn entries<T>(
    read: Result<T, Unreadable>,
    path: PathBuf,
    refused: impl FnOnce(Errno) -> Error,
) -> Result<T, Error> {
    match read {
        Ok(read) => Ok(read),
        Err(error) => Err(entry_error(error, path, refused)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use atomos_syscall::malformed::{Malformed, Unreadable};
    use atomos_syscall_process::Errno;

    use super::{Error, descriptor_links, entries, entry_error, passed_over};

    /// Technique: partition (a refusal of the kernel's; bytes that are no
    /// record, which no kernel writes and the reader cannot be handed);
    /// oracle: [`Error`]'s contract -- the refusal is the caller's, the
    /// bytes are the listing's, named by its path.
    #[test]
    fn an_entry_not_read_is_the_kernel_s_refusal_or_the_listing_s_bytes() {
        let refused = |errno| Error::Gone {
            pid: u32::from(errno == Errno::SRCH),
        };
        assert!(matches!(
            entry_error(
                Unreadable::Kernel(Errno::SRCH),
                PathBuf::from("/proc"),
                refused
            ),
            Error::Gone { pid: 1 }
        ));
        assert!(matches!(
            entries::<()>(
                Err(Unreadable::Kernel(Errno::SRCH)),
                PathBuf::from("/proc"),
                refused
            ),
            Err(Error::Gone { pid: 1 })
        ));
        assert!(matches!(
            entries(Ok(7), PathBuf::from("/proc"), refused),
            Ok(7)
        ));
        let malformed = Malformed::Record { at: 24, length: 4 };
        match entry_error(
            Unreadable::Malformed(malformed.clone()),
            PathBuf::from("/proc/7/fd"),
            refused,
        ) {
            Error::Entries { path, source } => {
                assert_eq!(path, PathBuf::from("/proc/7/fd"));
                assert_eq!(source, malformed);
            }
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-MONITOR-1. Technique: decision-table. Oracle: specification.
    ///
    /// A process that has ended -- its directory or a file in it gone
    /// (`ENOENT`), or a file opened through its directory, or opened before
    /// and read, after it ended (`ESRCH`) -- and one the kernel does not
    /// show (`EACCES`, `EPERM`) are passed over; any other answer is the
    /// machine's fault, which the sample is refused with.
    #[test]
    fn a_process_that_ended_or_is_hidden_is_passed_over_and_no_other() {
        for errno in [Errno::NOENT, Errno::SRCH, Errno::ACCESS, Errno::PERM] {
            assert!(passed_over(errno), "{errno}");
        }
        for errno in [Errno::NOTDIR, Errno::INVAL, Errno::IO] {
            assert!(!passed_over(errno), "{errno}");
        }
    }

    /// Verifies: REQ-MONITOR-2. Technique: fault-injection, partition. Oracle: specification.
    ///
    /// A process's `fd` as it is once descriptor 3, listed, has been closed:
    /// the descriptors around it are still open.
    #[test]
    fn a_descriptor_closed_since_the_listing_is_left_out_and_the_rest_are_read() {
        let directory = tempfile::tempdir().expect("a directory");
        symlink("/dev/pts/1", directory.path().join("0")).expect("a link");
        symlink("pipe:[9]", directory.path().join("4")).expect("a link");
        let descriptors = std::fs::File::open(directory.path()).expect("the descriptors");
        assert_eq!(
            descriptor_links(descriptors.as_fd(), &[0, 3, 4]),
            Ok(vec![(0, b"/dev/pts/1".to_vec()), (4, b"pipe:[9]".to_vec())])
        );
        assert_eq!(descriptor_links(descriptors.as_fd(), &[3]), Ok(Vec::new()));
    }
}
