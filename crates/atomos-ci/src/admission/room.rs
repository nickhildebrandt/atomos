// SPDX-License-Identifier: Apache-2.0

//! What a run's machines have room for, read from the kernel by the run
//! itself: the bounds of the control groups above it, what the host really
//! has free, and what each test's machines hold.
//!
//! - **The run's own groups** are its slice -- the innermost slice its
//!   process lies in, a gate's slice on a build VM, the scope the stage lays
//!   its tests in being one of its children -- and the groups below it.
//!   **The shared groups** are the bounded groups above it, which other runs
//!   and other accounts lie in too (`user.slice` where a build VM's
//!   administrator bounds it). What a group has left is its bound less what
//!   it holds that the kernel cannot take back at once
//!   (`atomos_syscall_process::control_group::Group::memory_held`, the one
//!   reader of it), the least of them by the one rule of a group's room
//!   that `atomos test` and the engine read theirs by too
//!   (`control_group::tightest::tightest_of`), and every group from the run's to the root is read
//!   (`atomos_syscall_process::control_group::bounded`), the root of a
//!   control-group namespace among them, where the run lies in one. A
//!   bound that cannot be read -- no group of the unified hierarchy named,
//!   a group's files gone -- is an error, never "no bound": the run starts
//!   nothing.
//! - **What the host has free** is the kernel's own estimate of what it can
//!   give a program without swapping, its reserves already kept back
//!   (`MemAvailable`): what another run on the host holds is in it.
//! - **What a test's machines hold** is the resident memory of its QEMUs and
//!   their TPMs' emulators (`VmRSS`: shared mappings with the anonymous ones,
//!   a guest's memory in a memfd too), found among the processes of the
//!   test's groups where it has any, else among its process's descendants.
//!
//! - **What the host keeps beside its guests** ([`Kept`]), read as the run
//!   starts: the ceiling for data waiting to be written back to its disks,
//!   what its kernel holds and keeps free, and the build's working set
//!   ([`WORKING_SET`], measured). Its room for guests is its memory less
//!   these (measurement 0501): guests that took them would leave the
//!   kernel reclaiming the build's pages under every allocation and every
//!   writer waiting (study hoststand §5).
//!
//! The run's room ([`Host::room`]), read as it starts, is the most its
//! machines may ever be given together: the least of what its own groups
//! have left, the bounds of the shared groups, and the host's room for
//! guests. What other runs hold in a shared group, or on the host, does not
//! lessen it: they end. At every decision what the host has free and what
//! every bounded group has left are read again ([`Reading`]): a machine they
//! cannot hold now waits rather than starts.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_quantity_notation::{Memory, Notation, Rounding};
use atomos_syscall_process::control_group::{self, Group, tightest::tightest_of};
use atomos_syscall_process::meminfo::Meminfo;

use crate::machine::{Kernel, Writeback, kernel_memory, placed, reserved_pages};

/// A mebibyte, in bytes.
const MEBIBYTE: u64 = 1 << 20;

/// What could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the kernel's could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// What.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file of the kernel's does not say what it always says.
    #[error("{} does not say {what}", path.display())]
    Unsaid {
        /// The file.
        path: PathBuf,
        /// What it does not say.
        what: &'static str,
    },
    /// The kernel's account of the memory is not as the kernel writes it.
    #[error("{} is not the kernel's account of the memory", path.display())]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What its one reader refused.
        #[source]
        source: atomos_syscall_process::meminfo::Error,
    },
    /// The bounds above the run, or what a bounded group holds, could not
    /// be read: no group of the unified hierarchy named, a group outside
    /// the run's control-group namespace, or a group's file gone or saying
    /// no count.
    #[error(transparent)]
    Group(#[from] control_group::Error),
    /// The size of a page, which `/proc/zoneinfo` counts in, could not be
    /// asked of the C library.
    #[error("the size of a page of memory could not be asked")]
    PageSize(#[source] atomos_syscall_process::Errno),
}

/// Where the kernel says what a run's machines have room for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// `/proc/meminfo`.
    meminfo: PathBuf,
    /// `/proc/zoneinfo`.
    zoneinfo: PathBuf,
    /// `/proc/sys/vm`.
    settings: PathBuf,
    /// The machine's name, `/proc/sys/kernel/hostname`.
    hostname: PathBuf,
    /// `/proc`.
    processes: PathBuf,
    /// The group the run's own process lies in: where the processes it
    /// starts are born, but for those it lays in groups of their own.
    group: PathBuf,
    /// The bounded groups of the run's own -- its slice and those below it
    /// -- the nearest first, each with its bound in bytes.
    own: Vec<(PathBuf, u64)>,
    /// The bounded groups above the run's slice, shared with others, the
    /// nearest first, each with its bound in bytes.
    shared: Vec<(PathBuf, u64)>,
}

/// What the run's machines may be given now, in mebibytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// What the host has free.
    pub available: u64,
    /// The least that any bounded group above the run has left, its own or
    /// shared; none where none is bounded.
    pub left: Option<u64>,
    /// The least that the run's own bounded groups have left: what only the
    /// run's own machines' ends free; none where none is bounded.
    pub own: Option<u64>,
}

impl Reading {
    /// What may be given now: the least of what the host has free and
    /// what every bounded group has left.
    #[must_use]
    pub fn least(&self) -> u64 {
        self.left
            .map_or(self.available, |left| left.min(self.available))
    }
}

/// What the build's files and programs need of the host's memory while the
/// guests run, beside the guests, the kernel and the data waiting to be
/// written, in mebibytes: the page cache the tier reads again and again --
/// the test programs, the images, QEMU, the firmware -- and the programs a
/// test runs beside its machines. Measured on effect part 4/5 alone
/// (measurement 0501).
pub const WORKING_SET: u64 = 20 * 1024;

/// The biggest single guest a tier boots, in mebibytes, as the run's broker
/// reserves it: the Management Plane's machine, held to 16 GiB (Q-513,
/// `atomos_config::requirements::PLANE_MEMORY`), and what its QEMU and its
/// TPM's emulator hold of their own beside it, with nothing on its screen
/// (`atomos_qemu::reservation::OWN`, measurement 0436). A host whose room
/// for guests is less refuses it ([`Kept::least`]).
pub const BIGGEST_GUEST: u64 = 16 * 1024 + 64;

/// What of the kernel's files does not say what it always says, as
/// [`Kept::read`] reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsaid {
    /// `/proc/meminfo`'s `MemTotal`.
    Total,
    /// `/proc/meminfo`'s fields the kernel's share is the rest of
    /// ([`kernel_memory`]).
    Kernel,
    /// `/proc/zoneinfo`'s zones ([`reserved_pages`]).
    Zones,
    /// The settings `dirty_bytes` and `dirty_ratio` ([`Writeback::of`]).
    Writeback,
}

impl Unsaid {
    /// What is not said, as a sentence names it.
    #[must_use]
    pub fn what(self) -> &'static str {
        match self {
            Self::Total => "MemTotal in kilobytes",
            Self::Kernel => "MemFree, Buffers, Cached, SwapCached and AnonPages in kilobytes",
            Self::Zones => "each zone's high watermark, protection and managed pages",
            Self::Writeback => "dirty_bytes and dirty_ratio as numbers",
        }
    }
}

/// What the host keeps beside its guests, in mebibytes: what its room for
/// them leaves of its memory ([`Kept::room`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// The host's memory (`MemTotal`).
    pub total: u64,
    /// The most data that may wait to be written ([`Writeback::ceiling`]):
    /// page cache that cannot be taken back until it is written.
    pub dirty: u64,
    /// What the kernel holds ([`kernel_memory`]) as the run starts, and the
    /// pages it keeps free ([`reserved_pages`]).
    pub kernel: u64,
    /// The build's working set ([`WORKING_SET`]).
    pub working: u64,
}

impl Kept {
    /// What a host of `total` mebibytes keeps beside its guests: the
    /// `kernel` mebibytes the kernel holds and keeps free, the build's
    /// `working` set, and the most data `writeback` lets wait beside the
    /// working set.
    #[must_use]
    pub fn reckoned(total: u64, kernel: u64, working: u64, writeback: Writeback) -> Self {
        Self {
            total,
            dirty: writeback
                .ceiling(working.saturating_mul(MEBIBYTE))
                .div_ceil(MEBIBYTE),
            kernel,
            working,
        }
    }

    /// What a host keeps beside its guests, by its kernel's account of the
    /// memory, `meminfo` (`/proc/meminfo`, as its one parser reads it), its
    /// text `zoneinfo`, and its settings `dirty_bytes` and `dirty_ratio`
    /// (`writeback`), with pages of `page` bytes, and the build's working
    /// set, [`WORKING_SET`] ([`Kept::reckoned`]).
    ///
    /// # Errors
    ///
    /// What the account or a text does not say of what it always says.
    pub fn read(
        meminfo: &Meminfo,
        zoneinfo: &str,
        writeback: (&str, &str),
        page: u64,
    ) -> Result<Self, Unsaid> {
        let total = meminfo.total().ok_or(Unsaid::Total)?;
        let kernel = kernel_memory(meminfo).ok_or(Unsaid::Kernel)?;
        let reserved = reserved_pages(zoneinfo).ok_or(Unsaid::Zones)?;
        let writeback = Writeback::of(writeback.0, writeback.1).ok_or(Unsaid::Writeback)?;
        Ok(Self::reckoned(
            total / MEBIBYTE,
            kernel
                .saturating_add(reserved.saturating_mul(page))
                .div_ceil(MEBIBYTE),
            WORKING_SET,
            writeback,
        ))
    }

    /// The room the host has for guests: its memory less what it keeps --
    /// the ceiling for data waiting to be written, the kernel's share and
    /// the build's working set; nought where they are more.
    #[must_use]
    pub fn room(&self) -> u64 {
        self.total
            .saturating_sub(self.dirty)
            .saturating_sub(self.kernel)
            .saturating_sub(self.working)
    }

    /// The least memory a host that keeps as much needs to run the biggest
    /// single guest ([`BIGGEST_GUEST`]): what it keeps, and the guest.
    #[must_use]
    pub fn least(&self) -> u64 {
        [self.dirty, self.kernel, self.working, BIGGEST_GUEST]
            .into_iter()
            .fold(0, u64::saturating_add)
    }
}

/// `mebibytes` of memory had, as the run and the preflight say them: by
/// the one writer of a quantity, in binary units, rounded down -- never
/// more than there is (CONTRIBUTING §5d rule 55).
#[must_use]
pub fn had(mebibytes: u64) -> String {
    Memory(mebibytes.saturating_mul(1 << 20)).written_rounded(Rounding::Down, &Notation::ENGLISH)
}

/// `mebibytes` of memory needed, rounded up: said so that a need above
/// what is had never reads as the same.
#[must_use]
pub fn needed(mebibytes: u64) -> String {
    Memory(mebibytes.saturating_mul(1 << 20)).written_rounded(Rounding::Up, &Notation::ENGLISH)
}

/// What a run's room is said by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said<'a> {
    /// What the run's own group has left.
    Own(&'a Path),
    /// The bound of a group above the run, in bytes.
    Shared(&'a Path, u64),
    /// The host's room for guests ([`Kept::room`]): no group bounds the run
    /// tighter.
    Host(Kept),
}

impl Host {
    /// The host `kernel`'s files describe, as this process's own group lies
    /// in it.
    ///
    /// # Errors
    ///
    /// [`Error::Group`] where this process's list of its control groups
    /// cannot be read or names no group of the unified hierarchy, or a
    /// bound above it cannot be read ([`crate::machine::placed`]): a bound
    /// unread is never taken for none, and a run whose room is not known
    /// starts nothing.
    pub fn of(kernel: &Kernel) -> Result<Self, Error> {
        let placed = placed(kernel)?;
        let slice = run_slice(&kernel.groups, &placed.listed);
        let (own, shared) = placed
            .bounds
            .into_iter()
            .map(|(group, bound)| (group.path().to_path_buf(), bound))
            .partition(|(group, _)| slice.as_ref().is_some_and(|slice| group.starts_with(slice)));
        Ok(Self {
            meminfo: kernel.meminfo.clone(),
            zoneinfo: kernel.zoneinfo.clone(),
            settings: kernel.settings.clone(),
            hostname: kernel.hostname.clone(),
            processes: kernel.processes.clone(),
            group: placed.group,
            own,
            shared,
        })
    }

    /// How many processes of the run's own group and of the groups below
    /// it the kernel's out-of-memory killer has killed, any kind of it
    /// (`memory.events`' `oom_kill`, counted up the hierarchy, read by
    /// [`Group::memory_events`], its one reader): read as every test
    /// starts and ends, it says whether one was killed while the test ran
    /// -- a test in no group of its own runs in it, its machines with it.
    ///
    /// # Errors
    ///
    /// Where the group's `memory.events` cannot be read -- the machine's
    /// own root and a group the memory controller is not handed to have
    /// none -- or holds no count.
    pub fn killed_for_memory(&self) -> Result<u64, control_group::Error> {
        Ok(Group::at(&self.group).memory_events()?.oom_kill)
    }

    /// The group whose bound is the tightest, its own or shared, and its
    /// bound in bytes: the one the kernel holds the run to first.
    #[must_use]
    pub fn bounding(&self) -> Option<(&Path, u64)> {
        self.own
            .iter()
            .chain(&self.shared)
            .map(|(group, bound)| (group.as_path(), *bound))
            .reduce(|tightest, group| {
                if group.1 < tightest.1 {
                    group
                } else {
                    tightest
                }
            })
    }

    /// The run's room in mebibytes, by `reading` as the run starts, and
    /// what says it: the least of what the run's own groups have left, the
    /// bounds of the shared groups above it, and the host's room for guests
    /// as `kept` reckons it.
    #[must_use]
    pub fn room(&self, reading: &Reading, kept: Kept) -> (u64, Said<'_>) {
        let mut room = (kept.room(), Said::Host(kept));
        if let Some(own) = reading.own
            && own < room.0
        {
            let nearest = self.own.first().map(|(group, _)| group.as_path());
            room = (own, nearest.map_or(Said::Host(kept), Said::Own));
        }
        for (group, bound) in &self.shared {
            if bound / MEBIBYTE < room.0 {
                room = (bound / MEBIBYTE, Said::Shared(group, *bound));
            }
        }
        room
    }

    /// The kernel's account of the memory, `/proc/meminfo`, read by its
    /// one parser (`atomos_syscall_process::meminfo`).
    ///
    /// # Errors
    ///
    /// Where the file cannot be read, or is not as the kernel writes it.
    fn account(&self) -> Result<Meminfo, Error> {
        let meminfo = read(&self.meminfo)?;
        atomos_syscall_process::meminfo::read(meminfo.as_bytes()).map_err(|source| {
            Error::Malformed {
                path: self.meminfo.clone(),
                source,
            }
        })
    }

    /// What the run's machines may be given now.
    ///
    /// # Errors
    ///
    /// Where `/proc/meminfo` or a bounded group's files cannot be read, or
    /// do not say what they always say.
    pub fn read(&self) -> Result<Reading, Error> {
        let said = |field: Option<u64>, what| {
            field
                .map(|bytes| bytes / MEBIBYTE)
                .ok_or_else(|| Error::Unsaid {
                    path: self.meminfo.clone(),
                    what,
                })
        };
        let account = self.account()?;
        let available = said(account.bytes("MemAvailable"), "MemAvailable in kilobytes")?;
        // The one rule of a group's room (`control_group::tightest`), over
        // the bounds read as the run began.
        let least = |groups: &[(PathBuf, u64)]| -> Result<Option<u64>, Error> {
            let groups = groups
                .iter()
                .map(|(group, bound)| (Group::at(group), *bound));
            Ok(tightest_of(groups)?.map(|tightest| tightest.left / MEBIBYTE))
        };
        let own = least(&self.own)?;
        let left = match (own, least(&self.shared)?) {
            (Some(own), Some(shared)) => Some(own.min(shared)),
            (own, shared) => own.or(shared),
        };
        Ok(Reading {
            available,
            left,
            own,
        })
    }

    /// What the host keeps beside its guests as the run starts
    /// ([`Kept::reckoned`]): its memory, what its kernel holds
    /// ([`kernel_memory`]) and keeps free ([`reserved_pages`]), its
    /// setting for data waiting to be written ([`Writeback`]), and the
    /// build's working set, [`WORKING_SET`].
    ///
    /// # Errors
    ///
    /// Where `/proc/meminfo`, `/proc/zoneinfo` or the settings
    /// `dirty_bytes` and `dirty_ratio` cannot be read, or do not say what
    /// they always say, or the size of a page cannot be asked.
    pub fn kept(&self) -> Result<Kept, Error> {
        let meminfo = self.account()?;
        let zoneinfo = read(&self.zoneinfo)?;
        let bytes = read(&self.settings.join("dirty_bytes"))?;
        let ratio = read(&self.settings.join("dirty_ratio"))?;
        let page = atomos_syscall_process::memory::page_size().map_err(Error::PageSize)?;
        // A page's size is far below what a u64 holds.
        let page = u64::try_from(page).unwrap_or(u64::MAX);
        Kept::read(&meminfo, &zoneinfo, (&bytes, &ratio), page).map_err(|unsaid| Error::Unsaid {
            path: match unsaid {
                Unsaid::Total | Unsaid::Kernel => self.meminfo.clone(),
                Unsaid::Zones => self.zoneinfo.clone(),
                Unsaid::Writeback => self.settings.clone(),
            },
            what: unsaid.what(),
        })
    }

    /// The machine's name, as its kernel says it; none where it says none.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        crate::machine::key(&std::fs::read_to_string(&self.hostname).ok()?)
    }

    /// The machines among `processes`: each QEMU and each TPM's emulator,
    /// by its name as the kernel keeps it. A process that ended meanwhile
    /// is none.
    #[must_use]
    pub fn machines_among(&self, processes: &[u32]) -> Vec<u32> {
        processes
            .iter()
            .copied()
            .filter(|pid| {
                std::fs::read_to_string(self.processes.join(pid.to_string()).join("comm"))
                    .is_ok_and(|comm| is_a_machine(comm.trim_end()))
            })
            .collect()
    }

    /// What the machines among `processes` hold, in mebibytes: the resident
    /// memory (`VmRSS`) of each QEMU and each TPM's emulator among them. A
    /// process that ended meanwhile holds nothing.
    #[must_use]
    pub fn machines(&self, processes: &[u32]) -> u64 {
        let kibibytes: u64 = self
            .machines_among(processes)
            .iter()
            .filter_map(|pid| {
                std::fs::read_to_string(self.processes.join(pid.to_string()).join("status"))
                    .ok()?
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("VmRSS:")?
                            .trim()
                            .strip_suffix("kB")?
                            .trim()
                            .parse::<u64>()
                            .ok()
                    })
            })
            .fold(0, u64::saturating_add);
        kibibytes >> 10
    }

    /// `pid` and every process descended from it, as each of its threads'
    /// `children` lists them: a test's processes where it runs in no group
    /// of its own. A process that ended meanwhile has none.
    #[must_use]
    pub fn descendants(&self, pid: u32) -> Vec<u32> {
        let mut found = BTreeSet::from([pid]);
        let mut next = vec![pid];
        while let Some(parent) = next.pop() {
            let tasks = self.processes.join(parent.to_string()).join("task");
            let Ok(threads) = std::fs::read_dir(&tasks) else {
                continue;
            };
            for thread in threads.filter_map(Result::ok) {
                let children =
                    std::fs::read_to_string(thread.path().join("children")).unwrap_or_default();
                for child in children
                    .split_whitespace()
                    .filter_map(|word| word.parse().ok())
                {
                    if found.insert(child) {
                        next.push(child);
                    }
                }
            }
        }
        found.into_iter().collect()
    }
}

/// Whether a process of `comm`, its name as the kernel keeps it -- the
/// first fifteen bytes -- is a machine's: a QEMU, or its TPM's emulator.
fn is_a_machine(comm: &str) -> bool {
    comm.starts_with("qemu-system") || comm == "swtpm"
}

/// The run's slice under `root`: the innermost slice the group `listed`
/// -- its path, as `/proc/self/cgroup`'s line `0::` gives it -- lies in,
/// which the run's tools gave it; none where it lies in none.
fn run_slice(root: &Path, listed: &str) -> Option<PathBuf> {
    let own = listed.trim_start_matches('/');
    let parts: Vec<&str> = own.split('/').collect();
    // A unit's type is its name's suffix, exactly as systemd writes it.
    let innermost = parts.iter().rposition(|part| {
        Path::new(part)
            .extension()
            .is_some_and(|kind| kind == "slice")
    })?;
    Some(
        parts
            .get(..=innermost)?
            .iter()
            .fold(root.to_path_buf(), |path, part| path.join(part)),
    )
}

/// The text of `path`.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Unread {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{BIGGEST_GUEST, Host, Kept, Reading, Said, Unsaid, WORKING_SET};
    use crate::machine::{Kernel, Writeback};

    /// A gibibyte, in bytes.
    const GIB: u64 = 1 << 30;

    /// A group under `at` bounded at `bound` bytes and holding `current`,
    /// of which `file` the page cache, `shmem` of it shared memory -- on
    /// the anonymous lists, so the rest of `file` on the file lists.
    fn bounded(group: &Path, (bound, current, file, shmem): (u64, u64, u64, u64)) {
        std::fs::create_dir_all(group).expect("made");
        std::fs::write(group.join("memory.max"), format!("{bound}\n")).expect("written");
        std::fs::write(group.join("memory.current"), format!("{current}\n")).expect("written");
        std::fs::write(
            group.join("memory.stat"),
            format!(
                "anon 1\nfile {file}\nkernel 2\nshmem {shmem}\ninactive_file {}\nactive_file 0\n\
                 slab_reclaimable 0\n",
                file - shmem
            ),
        )
        .expect("written");
    }

    /// The files of a kernel under `at`: `available` bytes free on the
    /// host of 251.7 GiB, the process in `cgroup`; the kernel holding 1 GiB
    /// and keeping 1024 pages free, and at most 1 GiB of data waiting to be
    /// written. Its groups' root lists the memory controller and has no
    /// `memory.max`, as a machine's root; every group from it to `cgroup` is
    /// handed the controller, bound at `max` where no bound was laid.
    fn kernel(at: &Path, available: u64, cgroup: &str) -> Kernel {
        let mut group = at.join("groups");
        std::fs::create_dir_all(&group).expect("made");
        std::fs::write(group.join("cgroup.controllers"), "cpu io memory pids\n").expect("written");
        for part in cgroup.split('/').filter(|part| !part.is_empty()) {
            group.push(part);
            std::fs::create_dir_all(&group).expect("made");
            std::fs::write(group.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
            if !group.join("memory.max").exists() {
                std::fs::write(group.join("memory.max"), "max\n").expect("written");
            }
        }
        std::fs::write(
            at.join("meminfo"),
            format!(
                "MemTotal: 263914184 kB\nMemFree: {} kB\nMemAvailable: {} kB\nBuffers: 0 kB\n\
                 Cached: 0 kB\nSwapCached: 0 kB\nAnonPages: 0 kB\n",
                263_914_184 - (1 << 20),
                available / 1024
            ),
        )
        .expect("written");
        std::fs::write(at.join("cgroup"), format!("0::{cgroup}\n")).expect("written");
        std::fs::write(
            at.join("zoneinfo"),
            "Node 0, zone   Normal\n        high     1024\n        managed  65000000\n        \
             protection: (0, 0, 0, 0, 0)\n",
        )
        .expect("written");
        std::fs::create_dir_all(at.join("settings")).expect("made");
        std::fs::write(at.join("settings/dirty_bytes"), format!("{GIB}\n")).expect("written");
        std::fs::write(at.join("settings/dirty_ratio"), "20\n").expect("written");
        Kernel {
            meminfo: at.join("meminfo"),
            cgroup: at.join("cgroup"),
            groups: at.join("groups"),
            hostname: at.join("hostname"),
            processes: at.join("processes"),
            zoneinfo: at.join("zoneinfo"),
            settings: at.join("settings"),
        }
    }

    /// The room of `host` by `reading`, beside what its files say it keeps.
    fn room_of<'a>(host: &'a Host, reading: &Reading) -> (u64, Said<'a>) {
        host.room(reading, host.kept().expect("kept"))
    }

    /// What the host of [`kernel`] keeps beside its guests, by its files:
    /// its 251.7 GiB, 1 GiB of data waiting, the 1 GiB its kernel holds
    /// and its 1024 pages kept free, and the build's working set.
    fn kept() -> Kept {
        let page = u64::try_from(atomos_syscall_process::memory::page_size().expect("a page"))
            .expect("a size");
        Kept {
            total: 257_728,
            dirty: 1024,
            kernel: ((1 << 30) + 1024 * page).div_ceil(1 << 20),
            working: WORKING_SET,
        }
    }

    /// Where a gate's run lies on a build VM: its slice in its account's
    /// manager, below `user.slice`.
    const GATE: &str = "/user.slice/user-1036.slice/user@1036.service/atomos.slice/\
                        gate.slice/gate.service";

    /// Verifies: REQ-CI-641. Technique: partition (the field there, absent,
    /// not in kibibytes). Oracle: specification: proc(5), `MemAvailable`,
    /// read by the file's one parser.
    #[test]
    fn the_available_memory_is_the_kernel_s_estimate() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let kernel = kernel(at.path(), 64 * GIB, "/");
        let host = Host::of(&kernel).expect("of");
        assert_eq!(host.read().expect("read").available, 64 * 1024);
        for (written, said) in [
            ("MemTotal: 1 kB\n", "does not say MemAvailable in kilobytes"),
            (
                "MemTotal: 1 kB\nMemAvailable: 1 MB\n",
                "is not the kernel's account of the memory",
            ),
        ] {
            std::fs::write(&kernel.meminfo, written).expect("written");
            // The account's own words, the parser's cause after them.
            let why = atomos_error::said(&host.read().expect_err(written));
            assert!(why.contains(said), "{why}");
        }
    }

    /// Verifies: REQ-CI-641. Technique: decision table (the run's own slice
    /// bounded or not; a shared group above it bounded or not, with less
    /// left than its bound; the host the least). Oracle: specification: the
    /// room is the least of what the run's own groups have left, the shared
    /// groups' bounds and the host's room for guests -- never what others hold in a
    /// shared group -- and what may be given now the least of every group's
    /// left and the host's free memory.
    #[test]
    fn the_room_is_the_run_s_own_left_and_the_bounds_above_it_and_others_holds_only_wait() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let groups = at.path().join("groups");
        let slice =
            groups.join("user.slice/user-1036.slice/user@1036.service/atomos.slice/gate.slice");
        let user = groups.join("user.slice");
        let host_room = (kept().room(), Said::Host(kept()));
        // The run's slice: 239 GiB of bound, 40 GiB held, 30 of it page
        // cache, 2 of that shared memory: 12 held, 227 left.
        bounded(&slice, (239 * GIB, 40 * GIB, 30 * GIB, 2 * GIB));
        // user.slice above it: bounded at 226.5 GiB, other accounts holding
        // 210 of it: 16.5 left.
        bounded(&user, (453 * GIB / 2, 210 * GIB, 0, 0));
        let host = Host::of(&kernel(at.path(), 100 * GIB, GATE)).expect("of");
        let reading = host.read().expect("read");
        assert_eq!(
            reading,
            Reading {
                available: 100 * 1024,
                left: Some(16 * 1024 + 512),
                own: Some(227 * 1024),
            }
        );
        assert_eq!(
            room_of(&host, &reading),
            (453 * 512, Said::Shared(user.as_path(), 453 * GIB / 2)),
            "the shared bound, not what others left of it"
        );
        assert_eq!(reading.least(), 16 * 1024 + 512, "others' holds wait");
        assert_eq!(
            host.bounding(),
            Some((user.as_path(), 453 * GIB / 2)),
            "the tightest bound, shared or own"
        );
        // user.slice bounded above what the run's own slice has left: the
        // run's own left.
        bounded(&user, (240 * GIB, 210 * GIB, 0, 0));
        let host = Host::of(&kernel(at.path(), 100 * GIB, GATE)).expect("of");
        let reading = host.read().expect("read");
        assert_eq!(
            room_of(&host, &reading),
            (227 * 1024, Said::Own(slice.as_path()))
        );
        // user.slice unbounded: the run's own left.
        std::fs::write(user.join("memory.max"), "max\n").expect("written");
        let host = Host::of(&kernel(at.path(), 100 * GIB, GATE)).expect("of");
        let reading = host.read().expect("read");
        assert_eq!(
            room_of(&host, &reading),
            (227 * 1024, Said::Own(slice.as_path()))
        );
        assert_eq!(reading.least(), 100 * 1024, "the host the lesser now");
        // The run's own slice bounded above the host's room for guests:
        // that room.
        bounded(&slice, (300 * GIB, 40 * GIB, 30 * GIB, 2 * GIB));
        let host = Host::of(&kernel(at.path(), 100 * GIB, GATE)).expect("of");
        let reading = host.read().expect("read");
        assert_eq!(reading.own, Some(288 * 1024));
        assert_eq!(room_of(&host, &reading), host_room);
        // Nothing bounded: the host's room for guests, not what it has
        // free.
        std::fs::write(slice.join("memory.max"), "max\n").expect("written");
        let host = Host::of(&kernel(at.path(), 20 * GIB, GATE)).expect("of");
        let reading = host.read().expect("read");
        assert_eq!((reading.left, reading.own), (None, None));
        assert_eq!(room_of(&host, &reading), host_room);
        assert_eq!(reading.least(), 20 * 1024);
        // A group below the slice is the run's own; a group that holds more
        // than its bound has nothing left.
        let service = slice.join("gate.service");
        bounded(&service, (8 * GIB, 9 * GIB, 0, 0));
        let host = Host::of(&kernel(at.path(), 250 * GIB, GATE)).expect("of");
        let reading = host.read().expect("read");
        assert_eq!(reading.own, Some(0));
        assert_eq!(room_of(&host, &reading), (0, Said::Own(service.as_path())));
        // Its bound the tightest, though a shared one lies above it.
        bounded(&user, (453 * GIB / 2, 210 * GIB, 0, 0));
        let host = Host::of(&kernel(at.path(), 250 * GIB, GATE)).expect("of");
        assert_eq!(host.bounding(), Some((service.as_path(), 8 * GIB)));
        std::fs::write(user.join("memory.max"), "max\n").expect("written");
        // A process in no slice: every bounded group above it is shared.
        bounded(&groups.join("lone"), (64 * GIB, 4 * GIB, 0, 0));
        let lone = Host::of(&kernel(at.path(), 250 * GIB, "/lone")).expect("of");
        let reading = lone.read().expect("read");
        assert_eq!((reading.own, reading.left), (None, Some(60 * 1024)));
        assert_eq!(
            room_of(&lone, &reading),
            (
                64 * 1024,
                Said::Shared(groups.join("lone").as_path(), 64 * GIB)
            )
        );
        // A process whose own group cannot be read is no host's.
        std::fs::remove_file(at.path().join("cgroup")).expect("removed");
        let error = Host::of(&Kernel {
            meminfo: at.path().join("meminfo"),
            cgroup: at.path().join("cgroup"),
            groups,
            hostname: at.path().join("hostname"),
            processes: at.path().join("processes"),
            zoneinfo: at.path().join("zoneinfo"),
            settings: at.path().join("settings"),
        })
        .expect_err("unread");
        assert!(
            atomos_error::said(&error).starts_with(&format!(
                "{} could not be read: ",
                at.path().join("cgroup").display()
            )),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-641. Technique: decision table (hosts as their
    /// kernels said them: build24 idle and build11 busy on 2026-12-28, each
    /// with the ceiling host-setup sets and with the kernel's default ratio;
    /// a workstation; a laptop smaller than what its host keeps; every page
    /// allowed to wait; none). Oracle: specification and measurement 0501:
    /// the room is the host's memory less the ceiling for data waiting to be
    /// written, the kernel's share and the build's working set -- about 208
    /// GiB of build24's 251.7, not the 239 GiB the former room, the run
    /// slice's bound, gave its guests, or the host's whole memory, which
    /// left the kernel, the page cache and the data waiting 12 GiB between
    /// them (hoststand §5). The breaker: the former formula, the host's
    /// memory with nothing kept, fails every row.
    #[test]
    fn the_host_s_room_for_guests_is_its_memory_less_what_it_keeps() {
        /// A row: the host's memory, what its kernel holds and keeps free,
        /// its writeback setting; the ceiling for data waiting and the room.
        struct Row {
            host: &'static str,
            total: u64,
            kernel: u64,
            writeback: Writeback,
            dirty: u64,
            room: u64,
        }
        const BYTES: Writeback = Writeback::Bytes(4 << 30);
        const RATIO: Writeback = Writeback::Ratio(20);
        // build24 idle: MemTotal 263914180 kB less MemFree 186798120,
        // Buffers 11696, Cached 55997180 and AnonPages 824844 -- 19807 MiB
        // -- and 148866 pages of 4 KiB kept free, 582 MiB. build11 beside
        // other lanes' gates: 16384 MiB and the same 582.
        let rows = [
            Row {
                host: "build24, 4 GiB of data waiting",
                total: 257_728,
                kernel: 20_389,
                writeback: BYTES,
                dirty: 4096,
                room: 212_763,
            },
            Row {
                host: "build24, a fifth of what may hold it",
                total: 257_728,
                kernel: 20_389,
                writeback: RATIO,
                dirty: 5120,
                room: 211_739,
            },
            Row {
                host: "build11, 4 GiB of data waiting",
                total: 257_728,
                kernel: 16_966,
                writeback: BYTES,
                dirty: 4096,
                room: 216_186,
            },
            Row {
                host: "a workstation of 64 GiB",
                total: 65_536,
                kernel: 2048,
                writeback: RATIO,
                dirty: 5120,
                room: 37_888,
            },
            Row {
                host: "a laptop of 16 GiB",
                total: 16_384,
                kernel: 1024,
                writeback: RATIO,
                dirty: 5120,
                room: 0,
            },
            Row {
                host: "every page may wait",
                total: 257_728,
                kernel: 20_389,
                writeback: Writeback::Ratio(100),
                dirty: u64::MAX.div_ceil(1 << 20),
                room: 0,
            },
            Row {
                host: "no page may wait",
                total: 257_728,
                kernel: 20_389,
                writeback: Writeback::Ratio(0),
                dirty: 0,
                room: 216_859,
            },
        ];
        assert_eq!(WORKING_SET, 20 * 1024, "measurement 0501's working set");
        for row in &rows {
            let kept = Kept::reckoned(row.total, row.kernel, WORKING_SET, row.writeback);
            assert_eq!(
                (kept.dirty, kept.room()),
                (row.dirty, row.room),
                "{}",
                row.host
            );
            assert!(kept.room() <= row.total, "{}", row.host);
            // The breaker: the former room, the host's memory with nothing
            // kept beside the guests.
            let former = Kept {
                dirty: 0,
                kernel: 0,
                working: 0,
                ..kept
            };
            assert_ne!(former.room(), row.room, "{}", row.host);
        }
        // On build24 the former room gave fifteen plane machines of 16 GiB
        // and their QEMUs' own; the host keeps room for twelve.
        let machine = atomos_qemu::reservation::needed(
            std::num::NonZeroU64::new(16 * 1024).expect("not nought"),
            atomos_qemu::machine::Display::None,
        );
        assert_eq!((257_728 / machine, 212_763 / machine), (15, 12));
    }

    /// Verifies: REQ-CI-641. Technique: boundary-value (a host of exactly
    /// the least memory, and of a mebibyte less, for each host of the
    /// table) and scenario (a workstation of 64 GiB, a laptop of 16).
    /// Oracle: specification: the coordinator's ruling 2 on guestroom -- the
    /// least memory of the effect stage is the room for the biggest single
    /// guest, the plane's machine as the broker reserves it, beside what the
    /// host keeps.
    #[test]
    fn the_least_memory_is_what_the_host_keeps_and_the_biggest_guest() {
        assert_eq!(
            BIGGEST_GUEST,
            atomos_qemu::reservation::needed(
                std::num::NonZeroU64::new(16 * 1024).expect("not nought"),
                atomos_qemu::machine::Display::None,
            )
        );
        // The table's hosts: memory, kernel, writeback, and the ceiling for
        // data waiting it reckons.
        for (total, kernel, writeback, dirty) in [
            (257_728, 20_389, Writeback::Bytes(4 << 30), 4096),
            (257_728, 20_389, Writeback::Ratio(20), 5120),
            (257_728, 16_966, Writeback::Bytes(4 << 30), 4096),
            (65_536, 2048, Writeback::Ratio(20), 5120),
            (16_384, 1024, Writeback::Ratio(20), 5120),
        ] {
            let kept = Kept::reckoned(total, kernel, WORKING_SET, writeback);
            let least = kernel + WORKING_SET + dirty + BIGGEST_GUEST;
            assert_eq!(kept.least(), least, "{total} {kernel}");
            let host = |total| Kept { total, ..kept };
            assert_eq!(host(least).room(), BIGGEST_GUEST, "{total} {kernel}");
            assert!(host(least - 1).room() < BIGGEST_GUEST, "{total} {kernel}");
        }
        assert_eq!(
            Kept::reckoned(65_536, 2048, WORKING_SET, Writeback::Bytes(4 << 30)).least(),
            43_072,
            "a workstation needs 42.1 GiB, the 64 GiB it has"
        );
        assert_eq!(
            Kept::reckoned(16_384, 1024, WORKING_SET, Writeback::Ratio(20)).least(),
            43_072,
            "a laptop of 16 GiB lacks 26 GiB"
        );
        assert!(
            Kept::reckoned(257_728, 20_389, WORKING_SET, Writeback::Ratio(100)).least()
                > u64::MAX >> 21,
            "where every page may wait, no memory is enough"
        );
    }

    /// Verifies: REQ-CI-641. Technique: scenario (atomos-build24's
    /// `/proc/meminfo` of 2026-12-28, idle, beside one zone) and error
    /// guessing (each text missing what the reckoning needs). Oracle:
    /// specification: what the host keeps is read from its kernel's texts
    /// alone -- `/proc/meminfo` by its one parser -- and what a text does
    /// not say is named by the text.
    #[test]
    fn what_the_host_keeps_is_its_kernel_s_texts_reckoned() {
        let meminfo = "MemTotal:       263914180 kB\nMemFree:        186798120 kB\n\
                       Buffers:           11696 kB\nCached:         55997180 kB\n\
                       SwapCached:            0 kB\nAnonPages:        824844 kB\n";
        let zoneinfo = "Node 0, zone   Normal\n        high     1024\n        managed  65000000\n        \
                        protection: (0, 0, 0, 0, 0)\n";
        // Each account read by the file's one parser, as the run reads it.
        let account = |text: &str| {
            atomos_syscall_process::meminfo::read(text.as_bytes()).expect("the kernel's own lines")
        };
        // 20282340 kB the kernel's and 1024 pages of 4 KiB kept free.
        assert_eq!(
            Kept::read(&account(meminfo), zoneinfo, ("4294967296\n", "20\n"), 4096),
            Ok(Kept {
                total: 257_728,
                dirty: 4096,
                kernel: 19_811,
                working: WORKING_SET,
            })
        );
        assert_eq!(
            Kept::read(&account(meminfo), zoneinfo, ("0\n", "20\n"), 4096).map(|kept| kept.dirty),
            Ok(WORKING_SET / 4)
        );
        for (meminfo, zoneinfo, writeback, unsaid) in [
            ("MemFree: 1 kB\n", zoneinfo, ("0", "20"), Unsaid::Total),
            ("MemTotal: 1 kB\n", zoneinfo, ("0", "20"), Unsaid::Kernel),
            (meminfo, "", ("0", "20"), Unsaid::Zones),
            (meminfo, zoneinfo, ("0", "a fifth"), Unsaid::Writeback),
        ] {
            assert_eq!(
                Kept::read(&account(meminfo), zoneinfo, writeback, 4096),
                Err(unsaid),
                "{}",
                unsaid.what()
            );
        }
    }

    /// Verifies: REQ-CI-641. Technique: error guessing (each file `kept`
    /// reads missing or saying what it never says) and scenario (a host of
    /// files whose kernel holds 1 GiB). Oracle: specification: what the
    /// host keeps is read from its kernel -- its memory, what the kernel
    /// holds and keeps free, the writeback setting -- and what cannot be
    /// read is said, naming the file, never taken for room.
    #[test]
    fn what_the_host_keeps_is_read_from_its_kernel_and_an_unread_file_is_named() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let host = Host::of(&kernel(at.path(), 100 * GIB, "/run.scope")).expect("of");
        assert_eq!(host.kept().expect("kept"), kept());
        let said = || host.kept().map_err(|error| atomos_error::said(&error));
        let settings = at.path().join("settings");
        // Under the kernel's ratio: a fifth of what may hold the data, the
        // working set and the data itself.
        std::fs::write(settings.join("dirty_bytes"), "0\n").expect("written");
        assert_eq!(said().map(|kept| kept.dirty), Ok(WORKING_SET / 4));
        std::fs::write(settings.join("dirty_ratio"), "a fifth\n").expect("written");
        assert_eq!(
            said(),
            Err(format!(
                "{} does not say dirty_bytes and dirty_ratio as numbers",
                settings.display()
            ))
        );
        std::fs::remove_file(settings.join("dirty_ratio")).expect("removed");
        assert!(said().is_err_and(|said| said.starts_with(&format!(
            "{} could not be read: ",
            settings.join("dirty_ratio").display()
        ))));
        std::fs::write(settings.join("dirty_ratio"), "20\n").expect("written");
        let zoneinfo = at.path().join("zoneinfo");
        let zones = std::fs::read_to_string(&zoneinfo).expect("the zones laid");
        std::fs::write(&zoneinfo, "Node 0, zone   Normal\n        high     1024\n")
            .expect("written");
        assert_eq!(
            said(),
            Err(format!(
                "{} does not say each zone's high watermark, protection and managed pages",
                zoneinfo.display()
            ))
        );
        std::fs::remove_file(&zoneinfo).expect("removed");
        assert!(said().is_err_and(|said| {
            said.starts_with(&format!("{} could not be read: ", zoneinfo.display()))
        }));
        std::fs::write(&zoneinfo, zones).expect("written");
        let meminfo = at.path().join("meminfo");
        std::fs::write(&meminfo, "MemTotal: 1 kB\nMemFree: 1 kB\n").expect("written");
        assert_eq!(
            said(),
            Err(format!(
                "{} does not say MemFree, Buffers, Cached, SwapCached and AnonPages in kilobytes",
                meminfo.display()
            ))
        );
        std::fs::write(&meminfo, "MemFree: 1 kB\n").expect("written");
        assert_eq!(
            said(),
            Err(format!(
                "{} does not say MemTotal in kilobytes",
                meminfo.display()
            ))
        );
        std::fs::write(&meminfo, "MemTotal: 1 MB\n").expect("written");
        assert!(said().is_err_and(|said| said.starts_with(&format!(
            "{} is not the kernel's account of the memory: ",
            meminfo.display()
        ))));
        std::fs::remove_file(&meminfo).expect("removed");
        assert!(said().is_err_and(|said| {
            said.starts_with(&format!("{} could not be read: ", meminfo.display()))
        }));
        // The machine's name, as its kernel says it; none where it says
        // none or one no host may have.
        assert_eq!(host.name(), None);
        std::fs::write(at.path().join("hostname"), "atomos-build24\n").expect("written");
        assert_eq!(host.name().as_deref(), Some("atomos-build24"));
        std::fs::write(at.path().join("hostname"), "no/host\n").expect("written");
        assert_eq!(host.name(), None);
    }

    /// Verifies: REQ-CI-641. Technique: error guessing (each file missing
    /// or saying what it never says). Oracle: specification: what cannot
    /// be read is said, naming the file, never taken for room.
    #[test]
    fn a_kernel_file_that_cannot_be_read_or_says_nothing_is_named() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let slice = at.path().join("groups/gate.slice");
        bounded(&slice, (239 * GIB, GIB, 0, 0));
        let host = Host::of(&kernel(at.path(), 100 * GIB, "/gate.slice/run.scope")).expect("of");
        let said = || host.read().map_err(|error| atomos_error::said(&error));
        std::fs::write(slice.join("memory.stat"), "anon 1\nfile 2\n").expect("written");
        assert_eq!(
            said(),
            Err(format!(
                "{} says no memory the kernel takes back: it says no `active_file` as one count \
                 of bytes",
                slice.join("memory.stat").display()
            ))
        );
        std::fs::write(at.path().join("meminfo"), "MemTotal: 1 kB\n").expect("written");
        assert_eq!(
            said(),
            Err(format!(
                "{} does not say MemAvailable in kilobytes",
                at.path().join("meminfo").display()
            ))
        );
        std::fs::remove_file(at.path().join("meminfo")).expect("removed");
        assert!(said().is_err_and(|said| said.starts_with(&format!(
            "{} could not be read: ",
            at.path().join("meminfo").display()
        ))));
    }

    /// Verifies: REQ-CI-641. Technique: scenario (atomos-build17 on
    /// 2026-12-27: `user.slice` bounded at 90 % of the host, 226.5 GiB,
    /// below what the host had available and four groups above the run's;
    /// the former room, `MemAvailable` less 4 GiB, admitted 242.8 GiB of
    /// guests, the slice's out-of-memory killer killed one, and another
    /// stood still until its watchdog reset it). Oracle: specification:
    /// every group of the chain above the run is read; the room is the
    /// bound the run shares, and no more is granted than that group leaves,
    /// its page cache counted free.
    #[test]
    fn a_bounded_parent_below_what_the_host_has_available_grants_no_more_than_it_leaves() {
        use std::collections::BTreeMap;
        use std::num::NonZeroU64;

        use atomos_qemu::machine::Display;
        use atomos_qemu::reservation::needed;

        use crate::admission::ledger::{Beside, Free, Ledger};

        let at = tempfile::tempdir().expect("a directory of the test's own");
        let groups = at.path().join("groups");
        let slice =
            groups.join("user.slice/user-1036.slice/user@1036.service/atomos.slice/gate.slice");
        let user = groups.join("user.slice");
        // The run's slice: 95 % of the host's 251.7 GiB, nothing held yet.
        let memory = 263_914_184 * 1024;
        bounded(&slice, (memory / 20 * 19, 0, 0, 0));
        // user.slice: 90 %, 243223302144 bytes; 10 GiB held, 6 of it page
        // cache.
        bounded(&user, (243_223_302_144, 10 * GIB, 6 * GIB, 0));
        // What the host had available: the former room, 242.8 GiB, and the
        // 4 GiB it kept back.
        let available = 2428 * GIB / 10 + 4 * GIB;
        let host = Host::of(&kernel(at.path(), available, GATE)).expect("of");
        let reading = host.read().expect("read");
        let room = room_of(&host, &reading);
        assert_eq!(
            room,
            (
                243_223_302_144 >> 20,
                Said::Shared(user.as_path(), 243_223_302_144)
            ),
            "the bound of user.slice, four groups above the run's"
        );
        assert_eq!(
            reading.least(),
            (243_223_302_144 - 4 * GIB) >> 20,
            "what user.slice leaves"
        );
        assert!(reading.available > room.0, "{reading:?}");
        // Fifteen plane machines of 16 GiB, a test each: the former room
        // admitted them all; the room counts fourteen; user.slice grants
        // thirteen, and the fourteenth waits.
        let machine = needed(
            NonZeroU64::new(16 * 1024).expect("not nought"),
            Display::None,
        );
        let former = (available >> 20) - 4 * 1024;
        assert_eq!(former / machine, 15);
        assert_eq!(room.0 / machine, 14);
        let mut ledger = Ledger::new(room.0);
        for (account, ticket) in (0..15).zip(0..) {
            ledger.admit(account, 1);
            ledger
                .ask(account, ticket, (machine, Beside::Held))
                .expect("within the room");
        }
        let free = Free {
            mebibytes: reading.least(),
            own: reading.own,
            resident: BTreeMap::new(),
        };
        assert_eq!(ledger.granted(&free).len(), 13);
        assert_eq!(ledger.waiting(), (13..15).collect::<Vec<u64>>());
    }

    /// Verifies: REQ-CI-641. Technique: fault injection (the list of the
    /// process's groups naming none of the unified hierarchy; a bound of
    /// the run's own and one above it gone; a group of the chain gone).
    /// Oracle: specification: a run whose bounds cannot be read has no
    /// room, said with the file, never the host's memory for want of a
    /// bound.
    #[test]
    fn a_run_whose_bounds_cannot_be_read_has_no_room() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let groups = at.path().join("groups");
        let slice =
            groups.join("user.slice/user-1036.slice/user@1036.service/atomos.slice/gate.slice");
        bounded(&slice, (239 * GIB, GIB, 0, 0));
        let kernel = kernel(at.path(), 100 * GIB, GATE);
        let said = || Host::of(&kernel).map_err(|error| atomos_error::said(&error));
        assert!(said().is_ok());
        std::fs::write(&kernel.cgroup, "1:name=systemd:/user.slice\n").expect("written");
        assert_eq!(
            said(),
            Err(format!(
                "{} names no group of the unified hierarchy: it has no line `0::<path>`",
                kernel.cgroup.display()
            ))
        );
        std::fs::write(&kernel.cgroup, format!("0::{GATE}\n")).expect("written");
        for unread in [
            slice.join("memory.max"),
            groups.join("user.slice/memory.max"),
            slice.join("gate.service/cgroup.controllers"),
        ] {
            let was = std::fs::read_to_string(&unread).expect("read");
            std::fs::remove_file(&unread).expect("removed");
            assert!(
                said()
                    .is_err_and(|said| said
                        .starts_with(&format!("{} could not be read: ", unread.display()))),
                "{:?}",
                said()
            );
            std::fs::write(&unread, was).expect("written");
        }
        assert!(said().is_ok());
    }

    /// Verifies: REQ-CI-641. Technique: scenario (a run in a container,
    /// in the root of its control-group namespace, its group bounded on
    /// the machine at 64 GiB). Oracle: specification (cgroups(7), "Cgroup
    /// namespaces"): the namespace's root, the mount, is the run's bounded
    /// group, shared -- no slice of the run's own lies under it --, and its
    /// room is that bound, not the host's room for guests.
    #[test]
    fn a_container_s_namespace_root_bounds_its_run() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let groups = at.path().join("groups");
        let kernel = kernel(at.path(), 100 * GIB, "/");
        bounded(&groups, (64 * GIB, 4 * GIB, 0, 0));
        let host = Host::of(&kernel).expect("of");
        let reading = host.read().expect("read");
        assert_eq!((reading.own, reading.left), (None, Some(60 * 1024)));
        assert_eq!(
            room_of(&host, &reading),
            (64 * 1024, Said::Shared(groups.as_path(), 64 * GIB))
        );
        assert_eq!(host.bounding(), Some((groups.as_path(), 64 * GIB)));
        // The machine's own root, without memory.max: the host's room for
        // guests.
        std::fs::remove_file(groups.join("memory.max")).expect("removed");
        let host = Host::of(&kernel).expect("of");
        let reading = host.read().expect("read");
        assert_eq!(
            room_of(&host, &reading),
            (kept().room(), Said::Host(kept()))
        );
        assert_eq!(host.bounding(), None);
    }

    /// A process `pid` under `processes`, named `comm`, resident `rss`
    /// kibibytes of which `shared` in shared mappings, each of its threads
    /// with the children it started.
    fn process(
        processes: &Path,
        (pid, comm): (u32, &str),
        (rss, shared): (u64, u64),
        threads: &[(u32, &str)],
    ) {
        let at = processes.join(pid.to_string());
        for (thread, children) in threads {
            let task = at.join("task").join(thread.to_string());
            std::fs::create_dir_all(&task).expect("made");
            std::fs::write(task.join("children"), children).expect("written");
        }
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("comm"), format!("{comm}\n")).expect("written");
        std::fs::write(
            at.join("status"),
            format!(
                "Name:\t{comm}\nVmRSS:\t{rss} kB\nRssAnon:\t{} kB\nRssShmem:\t{shared} kB\n",
                rss - shared
            ),
        )
        .expect("written");
    }

    /// Verifies: REQ-CI-641. Technique: partition (a QEMU whose guest is
    /// anonymous memory, one whose guest is a shared mapping, a TPM's
    /// emulator, a build, a process that ended; a grandchild whose thread
    /// started it). Oracle: specification: what a test's machines hold is
    /// the whole resident memory of its QEMUs and TPMs' emulators, shared
    /// mappings with it, and nothing of its other processes.
    #[test]
    fn a_test_s_machines_hold_the_resident_memory_of_its_qemus_and_tpms_shared_mappings_too() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let processes = at.path().join("processes");
        // The test (10) started the atomos program (20) and a build (21);
        // a thread of the program (31) started a plane machine (40) whose
        // guest is anonymous memory, its TPM (41), and a desk (42) whose
        // guest lies in a memfd.
        let plane = 16 * 1024 * 1024 + 40_000;
        let desk = 2 * 1024 * 1024 + 50_000;
        // QEMU's name as the kernel keeps it: its program's first fifteen
        // bytes.
        let qemu: String = Path::new(atomos_qemu::machine::QEMU)
            .file_name()
            .and_then(|name| name.to_str())
            .expect("QEMU's program has a name")
            .chars()
            .take(15)
            .collect();
        process(
            &processes,
            (10, "qemu_routed-0a1"),
            (9000, 0),
            &[(10, "20 21")],
        );
        process(
            &processes,
            (20, "atomos"),
            (50_000, 0),
            &[(20, ""), (31, "40 41 42")],
        );
        process(&processes, (21, "rustc"), (2_000_000, 0), &[(21, "")]);
        process(&processes, (40, &qemu), (plane, 0), &[(40, "")]);
        process(&processes, (41, "swtpm"), (8000, 0), &[(41, "")]);
        process(
            &processes,
            (42, &qemu),
            (desk, 2 * 1024 * 1024),
            &[(42, "")],
        );
        let host = Host::of(&kernel(at.path(), GIB, "/gate.slice/run.scope")).expect("of");
        let mut found = host.descendants(10);
        found.sort_unstable();
        assert_eq!(found, vec![10, 20, 21, 40, 41, 42]);
        assert_eq!(
            host.machines(&found),
            (plane + 8000 + desk) >> 10,
            "the plane machine, its TPM and the desk with its memfd; not the build"
        );
        assert_eq!(
            host.machines(&[99]),
            0,
            "a process that ended holds nothing"
        );
        assert_eq!(host.descendants(99), vec![99]);
        // A number the walk met before -- the test's own, which a process
        // that ended gave up and the desk's child took while the walk read
        // -- is walked once: the walk ends.
        std::fs::write(processes.join("42/task/42/children"), "10").expect("written");
        let mut again = host.descendants(10);
        again.sort_unstable();
        assert_eq!(again, found);
    }

    /// Verifies: REQ-CI-641. Technique: scenario (this process's own
    /// kernel). Oracle: specification: the room of the machine the test
    /// runs on is read, and is no more than the host's memory; what it
    /// keeps beside its guests is read from its own kernel.
    #[test]
    fn this_host_s_room_is_read() {
        let host = Host::of(&Kernel::this()).expect("of");
        let reading = host.read().expect("read");
        // What this host keeps: a kernel that holds something, and its own
        // setting for the data waiting.
        let kept = host.kept().expect("kept");
        assert!(reading.least() <= kept.total, "{reading:?}");
        assert!(host.room(&reading, kept).0 <= kept.room(), "{reading:?}");
        assert!(kept.kernel > 0 && kept.working == WORKING_SET, "{kept:?}");
        assert_eq!(
            host.machines(&[std::process::id()]),
            0,
            "the test is no machine"
        );
    }
}
