// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's control groups, version 2 (the unified hierarchy, the
//! kernel's `Documentation/admin-guide/cgroup-v2.rst`): the group a process
//! is in, a group made beneath another and removed, a process moved into
//! one, the controllers one hands down, and what the kernel accounts to
//! one -- the one reader of `cpu.stat` ([`cpu_stat`]), `memory.peak`
//! ([`memory_peak`]), `memory.stat` ([`memory_stat`]), `memory.events`
//! ([`memory_events`]) and the pressure files ([`pressure`]) in atomos, and
//! of what a group holds and has left of its bound ([`Group::memory_held`],
//! [`Group::memory_holding`], [`Group::memory_left`], [`bounded`]) and of
//! which group along a process's path leaves it least ([`tightest`]) (the
//! coordinator's rulings of 2026-12-23 and 2026-12-27 and cioneworld's of
//! 2026-12-24: every crate that reads them reads them here, the CI's
//! driver among them, which links no atomos-syscall). The CI's driver
//! makes, moves, weighs, empties and watches its tests' groups here too,
//! since block cirust7 (item 8, the coordinator's ruling of 2026-12-24):
//! the group operations have one implementation.
//!
//! Each is a file of the hierarchy's, read or written whole through the
//! standard library, as [`crate::locked`]'s are: no call here is a system
//! call of its own, and none is `unsafe`.

pub mod cpu_stat;
pub mod memory_events;
pub mod memory_peak;
pub mod memory_stat;
pub mod pressure;
pub mod tightest;

use std::path::{Path, PathBuf};

use crate::process::ProcessorTime;

/// What reading, making, writing or removing a group met.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or a directory of the hierarchy could not be read, made,
    /// written or removed.
    #[error("{} could not be {what}", path.display())]
    Io {
        /// What could not be.
        path: PathBuf,
        /// What could not be done to it: read, made, written or removed.
        what: &'static str,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
    /// A group's `cpu.stat` says nothing [`cpu_stat::read`] can take: the
    /// kernel never writes it so.
    #[error("{} says no processor time its reader can take", path.display())]
    ProcessorTimeUnread {
        /// The file.
        path: PathBuf,
        /// What the reader refused.
        #[source]
        source: cpu_stat::Error,
    },
    /// A group's `memory.peak` says nothing [`memory_peak::read`] can take:
    /// the kernel never writes it so.
    #[error("{} says no peak its reader can take", path.display())]
    MemoryPeakUnread {
        /// The file.
        path: PathBuf,
        /// What the reader refused.
        #[source]
        source: memory_peak::Error,
    },
    /// A group's single-value file of memory -- `memory.current`, or
    /// `memory.max` where it does not say `max` -- says no count of bytes
    /// [`memory_peak::read`] can take: the kernel never writes it so.
    #[error("{} says no count of bytes its reader can take", path.display())]
    Uncounted {
        /// The file.
        path: PathBuf,
        /// What the reader refused.
        #[source]
        source: memory_peak::Error,
    },
    /// A group's `memory.stat` says nothing [`memory_stat::reclaimable`]
    /// can take: the kernel never writes it so.
    #[error("{} says no memory the kernel takes back", path.display())]
    MemoryStatUnread {
        /// The file.
        path: PathBuf,
        /// What the reader refused.
        #[source]
        source: memory_stat::Error,
    },
    /// A group's `memory.events` says nothing [`memory_events::read`] can
    /// take: the kernel never writes it so.
    #[error("{} says no counts of memory events its reader can take", path.display())]
    MemoryEventsUnread {
        /// The file.
        path: PathBuf,
        /// What the reader refused.
        #[source]
        source: memory_events::Error,
    },
    /// A group's pressure file says nothing [`pressure::read`] can take:
    /// the kernel never writes it so.
    #[error("{} says no pressure its reader can take", path.display())]
    PressureUnread {
        /// The file.
        path: PathBuf,
        /// What the reader refused.
        #[source]
        source: pressure::Error,
    },
    /// A file of the hierarchy says nothing its reader can take: the kernel
    /// never writes it so.
    #[error("{}: {why}", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What it says, and why it cannot be taken.
        why: String,
    },
    /// A process's list of groups names none of the unified hierarchy.
    #[error(
        "{} names no group of the unified hierarchy: it has no line `0::<path>`",
        path.display()
    )]
    Ungrouped {
        /// The list.
        path: PathBuf,
    },
    /// A group's path, as a process's list of groups gives it, that climbs
    /// (`..`) or names the current directory (`.`): a group outside the
    /// process's control-group namespace is listed by `..`
    /// (`cgroup_namespaces(7)`), and no file outside the hierarchy's mount is
    /// read.
    #[error(
        "`{group}` names no group beneath the hierarchy's mount: a part of it climbs (`..`) or \
         names the current directory (`.`)"
    )]
    Climbs {
        /// The path.
        group: String,
    },
    /// A name that cannot name a group beneath another.
    #[error(
        "`{name}` names no group beneath another: a group's name is one part of a path of up \
         to 255 bytes, without a NUL or a line's end, never `.` or `..`"
    )]
    Unnamed {
        /// The name.
        name: String,
    },
}

/// Where the unified hierarchy is mounted and where the processes are
/// listed: the system's, or a test's stand-ins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hierarchy {
    /// The unified hierarchy's mount, `/sys/fs/cgroup`.
    pub mount: PathBuf,
    /// The processes, `/proc`.
    pub processes: PathBuf,
}

impl Hierarchy {
    /// The system's.
    #[must_use]
    pub fn system() -> Self {
        Self {
            mount: PathBuf::from("/sys/fs/cgroup"),
            processes: PathBuf::from("/proc"),
        }
    }

    /// The group this process is in, by its line of the unified hierarchy
    /// in `/proc/self/cgroup` ([`listed_group`]).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the list cannot be read, [`Error::Ungrouped`]
    /// where it has no such line.
    pub fn own_group(&self) -> Result<Group, Error> {
        self.listed_by("self")
    }

    /// The group process `pid` is in, by its line of the unified hierarchy
    /// in `/proc/<pid>/cgroup` ([`listed_group`]).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the list cannot be read -- no such process --,
    /// [`Error::Ungrouped`] where it has no such line.
    pub fn group_of(&self, pid: u32) -> Result<Group, Error> {
        self.listed_by(&pid.to_string())
    }

    /// The group the list of groups of the process directory `process`
    /// names, beneath the mount.
    fn listed_by(&self, process: &str) -> Result<Group, Error> {
        let group = listed_at(&self.processes.join(process).join("cgroup"))?;
        Ok(Group::at(self.mount.join(group.trim_start_matches('/'))))
    }
}

/// What a group may take of the processor in each period, as its
/// `cpu.max` says it: a quota of microseconds, or none -- the kernel's
/// `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceiling {
    /// The microseconds of the processor its processes may take together in
    /// each period, across every processor; none for no quota.
    pub quota: Option<u64>,
    /// The period, in microseconds: the kernel's default is 100,000, a
    /// tenth of a second.
    pub period: u64,
}

impl Ceiling {
    /// The line `cpu.max` takes: `<quota> <period>`, or `max <period>`.
    #[must_use]
    pub fn line(self) -> String {
        match self.quota {
            Some(quota) => format!("{quota} {}", self.period),
            None => format!("max {}", self.period),
        }
    }
}

/// The path of the group of the unified hierarchy that the process's list
/// of groups at `path` (`/proc/<pid>/cgroup`) names ([`listed_group`], by
/// which every list is parsed), read.
///
/// # Errors
///
/// [`Error::Io`] where the list cannot be read, [`Error::Ungrouped`]
/// where it has no line `0::`.
pub fn listed_at(path: &Path) -> Result<String, Error> {
    listed_group(&read(path)?)
        .map(str::to_owned)
        .ok_or_else(|| Error::Ungrouped {
            path: path.to_path_buf(),
        })
}

/// The path of the group of the unified hierarchy in a process's list of
/// groups (`/proc/<pid>/cgroup`, cgroups(7)): its line `0::<path>`, the
/// path from the hierarchy's root.
#[must_use]
pub fn listed_group(listed: &str) -> Option<&str> {
    listed.lines().find_map(|line| line.strip_prefix("0::"))
}

/// The group `group` names -- a path from the root of the hierarchy
/// mounted at `mount`, as [`listed_group`] reads it -- and every group
/// above it whose `memory.max` binds ([`Group::memory_bound`]), the
/// nearest first, each with its bound in bytes: every bound the kernel
/// holds the group's processes to.
///
/// Each group is read by the controllers handed down to it
/// ([`Group::has_controller`]): one not handed `memory` has no `memory.max`
/// and binds nothing; one handed it has the file, and its bound is read.
/// The hierarchy's own root has none -- `memory.max` "exists on non-root
/// cgroups" (cgroup-v2.rst) -- and binds nothing; but where the mount is the
/// root of a control-group namespace -- a container's, its group a non-root
/// one of the machine's, listed as `/` -- its `memory.max` is there, and is
/// read: only at the mount is a `memory.max` that is not there the root's.
///
/// # Errors
///
/// [`Error::Climbs`] where `group` climbs (`..`) -- a group outside the
/// process's control-group namespace -- or names the current directory
/// (`.`); [`Error::Io`] where a group's `cgroup.controllers`
/// cannot be read -- its directory gone or never there -- or the
/// `memory.max` of a group handed the memory controller; and
/// [`Error::Uncounted`] where a bound is no count of bytes. A bound that
/// cannot be read is never taken for none.
pub fn bounded(mount: &Path, group: &str) -> Result<Vec<(Group, u64)>, Error> {
    let own = group.trim_start_matches('/');
    if own.split('/').any(|part| part == ".." || part == ".") {
        return Err(Error::Climbs {
            group: group.to_owned(),
        });
    }
    let mut path = mount.to_path_buf();
    if !own.is_empty() {
        path.push(own);
    }
    let mut bounded = Vec::new();
    loop {
        let group = Group::at(&path);
        if group.has_controller("memory")? {
            match group.memory_bound() {
                Ok(Some(bound)) => bounded.push((group, bound)),
                Ok(None) => {}
                Err(Error::Io { source, .. })
                    if path == mount && source.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        if path == mount || !path.pop() || !path.starts_with(mount) {
            return Ok(bounded);
        }
    }
}

/// What a group holds that the kernel cannot take back at once, in bytes
/// ([`Group::memory_holding`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Holding {
    /// All of it ([`Group::memory_held`]).
    pub held: u64,
    /// Of that, what the kernel holds for the group's processes: never
    /// more than [`Holding::held`].
    pub kernel: u64,
}

/// One reading of a group's `memory.current` and `memory.stat`
/// ([`Group::memory_read`]).
struct MemoryRead {
    /// What the group holds that the kernel cannot take back at once.
    held: u64,
    /// `memory.stat`, whole.
    stat: String,
    /// Where `memory.stat` was read.
    path: PathBuf,
}

/// A group of the unified hierarchy, by its directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group(PathBuf);

impl Group {
    /// The group whose directory is `path`.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    /// Its directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// A group made beneath this one, named `name` (`mkdir(2)` in its
    /// directory): empty, with every file the kernel gives a group.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] where `name` is no one part of a path;
    /// [`Error::Io`] where it cannot be made -- `EACCES` where this process
    /// may not write the group, `EEXIST` where one of the name is there.
    pub fn made(&self, name: &str) -> Result<Self, Error> {
        let path = self.0.join(named(name)?);
        std::fs::create_dir(&path).map_err(|source| Error::Io {
            path: path.clone(),
            what: "made",
            source,
        })?;
        Ok(Self(path))
    }

    /// The group beneath this one named `name`, made where it is not there
    /// ([`Group::made`]): a group of a fixed name that a run lays once and
    /// finds again.
    ///
    /// # Errors
    ///
    /// Those of [`Group::made`] where it is not there.
    pub fn beneath(&self, name: &str) -> Result<Self, Error> {
        let path = self.0.join(named(name)?);
        if path.is_dir() {
            Ok(Self(path))
        } else {
            self.made(name)
        }
    }

    /// The process `pid` moved into this group, every thread of it
    /// (`cgroup.procs`): what it starts from then on is born here.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: `EACCES` where this process may not write the
    /// `cgroup.procs` of the nearest group above both this one and the one
    /// the process is in (cgroup-v2.rst, "Delegation Containment"); `EBUSY` where this group hands
    /// a controller down to groups beneath it, which then hold its
    /// processes; `ESRCH` where there is no such process.
    pub fn admit(&self, pid: u32) -> Result<(), Error> {
        write(&self.0.join("cgroup.procs"), &pid.to_string())
    }

    /// The processes in this group itself, not those beneath it
    /// (`cgroup.procs`), each by its ID.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the list cannot be read, [`Error::Unread`] where
    /// a line of it is no process's ID.
    pub fn processes(&self) -> Result<Vec<u32>, Error> {
        let path = self.0.join("cgroup.procs");
        let listed = read(&path)?;
        listed
            .lines()
            .map(|line| {
                line.parse().map_err(|_| Error::Unread {
                    path: path.clone(),
                    why: format!("`{}` is no process's ID", line.escape_debug()),
                })
            })
            .collect()
    }

    /// Whether this group may hand `controller` down to the groups beneath
    /// it: whether its `cgroup.controllers`, the controllers the group
    /// above handed down to it, names it.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the list cannot be read.
    pub fn has_controller(&self, controller: &str) -> Result<bool, Error> {
        Ok(self.controllers()?.iter().any(|named| named == controller))
    }

    /// The controllers this group may hand down to the groups beneath it,
    /// as its `cgroup.controllers` names them, in its order.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the list cannot be read.
    pub fn controllers(&self) -> Result<Vec<String>, Error> {
        let listed = read(&self.0.join("cgroup.controllers"))?;
        Ok(listed.split_whitespace().map(str::to_owned).collect())
    }

    /// `controller` handed down to the groups beneath this one
    /// (`cgroup.subtree_control`): each of them has its files from then on.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: `EBUSY` where this group holds a process itself, as
    /// only a group without one may hand a controller down (the kernel's
    /// rule of no processes inside); `ENOENT` where this group was not
    /// handed it.
    pub fn hand_down(&self, controller: &str) -> Result<(), Error> {
        write(
            &self.0.join("cgroup.subtree_control"),
            &format!("+{controller}"),
        )
    }

    /// Every controller of `controllers` handed down to the groups beneath
    /// this one in one write (`cgroup.subtree_control`, `+<name>` each, a
    /// space between): all of them or, where one cannot be, none.
    ///
    /// # Errors
    ///
    /// Those of [`Group::hand_down`].
    pub fn hand_down_each(&self, controllers: &[&str]) -> Result<(), Error> {
        let line = controllers
            .iter()
            .map(|controller| format!("+{controller}"))
            .collect::<Vec<_>>()
            .join(" ");
        write(&self.0.join("cgroup.subtree_control"), &line)
    }

    /// This group's weight against its siblings where they contend for the
    /// processor (`cpu.weight`, 1 to 10,000; 100 by default).
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: `ENOENT` in a group the group above hands no `cpu`
    /// controller down to, `ERANGE` for a weight outside the kernel's.
    pub fn weigh(&self, weight: u16) -> Result<(), Error> {
        write(&self.0.join("cpu.weight"), &weight.to_string())
    }

    /// What this group and those beneath it may take of the processor in
    /// each period (`cpu.max`), written as [`Ceiling::line`] says it.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: `ENOENT` in a group the group above hands no `cpu`
    /// controller down to.
    pub fn limit(&self, ceiling: Ceiling) -> Result<(), Error> {
        write(&self.0.join("cpu.max"), &ceiling.line())
    }

    /// Every process of this group and of those beneath it killed at once
    /// (`cgroup.kill`): the kernel sends each `SIGKILL`, and a process
    /// forked meanwhile too.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the file cannot be written: `ENOENT` in the
    /// hierarchy's root, and in a kernel older than 5.14.
    pub fn kill(&self) -> Result<(), Error> {
        write(&self.0.join("cgroup.kill"), "1")
    }

    /// Whether this group or one beneath it holds a process, as its
    /// `cgroup.events` says (`populated 1`).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the file cannot be read, [`Error::Unread`] where
    /// it has no line `populated 0` or `populated 1`.
    pub fn populated(&self) -> Result<bool, Error> {
        let path = self.0.join("cgroup.events");
        match events(&path, "populated")? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(Error::Unread {
                path,
                why: format!("`populated {other}` is neither 0 nor 1"),
            }),
        }
    }

    /// Every process of this group and of every group beneath it
    /// ([`Group::processes`] of each): a process whose parent ended stays
    /// in its group, where a walk of its parents' children loses it.
    ///
    /// # Errors
    ///
    /// Those of [`Group::processes`], and [`Error::Io`] where a group's
    /// directory cannot be read.
    pub fn every_process(&self) -> Result<Vec<u32>, Error> {
        let mut found = Vec::new();
        let mut groups = vec![self.clone()];
        while let Some(group) = groups.pop() {
            let entries = std::fs::read_dir(&group.0).map_err(|source| Error::Io {
                path: group.0.clone(),
                what: "read",
                source,
            })?;
            found.extend(group.processes()?);
            groups.extend(
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                    .map(|entry| Self(entry.path())),
            );
        }
        Ok(found)
    }

    /// What the processes in this group and in every group beneath it
    /// spent of the processor while they were in it ([`cpu_stat::read`] of
    /// its `cpu.stat`), which the kernel keeps for every group, whatever
    /// its controllers.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the file cannot be read,
    /// [`Error::ProcessorTimeUnread`] where it says nothing
    /// [`cpu_stat::read`] can take.
    pub fn processor_time(&self) -> Result<ProcessorTime, Error> {
        let path = self.0.join("cpu.stat");
        cpu_stat::read(&read(&path)?).map_err(|source| Error::ProcessorTimeUnread { path, source })
    }

    /// How much of the time the tasks of this group and of those beneath it
    /// waited for `resource`, lately and since it was made
    /// ([`pressure::read`] of its pressure file), which the kernel keeps for
    /// every group, whatever its controllers, where it keeps pressure stall
    /// information at all.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the file cannot be read -- `ENOENT` where the
    /// kernel keeps no pressure (`CONFIG_PSI` off, or `psi=0` at its
    /// start) --, [`Error::PressureUnread`] where it says nothing
    /// [`pressure::read`] can take.
    pub fn pressure(&self, resource: pressure::Resource) -> Result<pressure::Pressure, Error> {
        let path = self.0.join(resource.file());
        pressure::read(&read(&path)?).map_err(|source| Error::PressureUnread { path, source })
    }

    /// The most memory charged to this group and those beneath it at once
    /// since it was made, in bytes ([`memory_peak::read`] of its
    /// `memory.peak`): a group has the file where the group above hands
    /// the memory controller down.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the file cannot be read -- `ENOENT` in a group
    /// without the controller --, [`Error::MemoryPeakUnread`] where it says
    /// nothing [`memory_peak::read`] can take.
    pub fn memory_peak(&self) -> Result<u64, Error> {
        let path = self.0.join("memory.peak");
        memory_peak::read(&read(&path)?).map_err(|source| Error::MemoryPeakUnread { path, source })
    }

    /// How often the kernel met this group's memory boundaries, its own and
    /// those beneath it counted ([`memory_events::read`] of its
    /// `memory.events`): the processes its out-of-memory killer ended in
    /// them among the counts.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the file cannot be read -- `ENOENT` in a group
    /// without the controller --, [`Error::MemoryEventsUnread`] where it
    /// says nothing [`memory_events::read`] can take.
    pub fn memory_events(&self) -> Result<memory_events::MemoryEvents, Error> {
        let path = self.0.join("memory.events");
        memory_events::read(&read(&path)?)
            .map_err(|source| Error::MemoryEventsUnread { path, source })
    }

    /// What this group and those beneath it may hold at most, in bytes
    /// (`memory.max`, a single-value file): none where it says `max`, no
    /// bound.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the file cannot be read -- `ENOENT` in a group
    /// without the controller, and in the root --, [`Error::Uncounted`]
    /// where it says neither `max` nor one count of bytes.
    pub fn memory_bound(&self) -> Result<Option<u64>, Error> {
        let path = self.0.join("memory.max");
        let text = read(&path)?;
        if text == "max\n" {
            return Ok(None);
        }
        memory_peak::read(&text)
            .map(Some)
            .map_err(|source| Error::Uncounted { path, source })
    }

    /// What this group and those beneath it hold that the kernel cannot
    /// take back at once, in bytes: `memory.current` less what its
    /// `memory.stat` says it can ([`memory_stat::reclaimable`]) -- the
    /// file pages on its reclaim lists and its reclaimable slab, as
    /// `MemAvailable` counts them for the machine; its shared memory and
    /// tmpfs held.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where either file cannot be read, [`Error::Uncounted`]
    /// where `memory.current` is no count of bytes,
    /// [`Error::MemoryStatUnread`] where `memory.stat` says none of what
    /// the kernel takes back.
    pub fn memory_held(&self) -> Result<u64, Error> {
        self.memory_read().map(|read| read.held)
    }

    /// What this group and those beneath it hold that the kernel cannot
    /// take back at once ([`Group::memory_held`]), and of that what the
    /// kernel holds for their processes ([`memory_stat::kernel_held`]):
    /// their slab, stacks, page tables, per-processor and vmalloc'd
    /// memory -- the one reading of both, from one reading of each file.
    ///
    /// # Errors
    ///
    /// Those of [`Group::memory_held`], and [`Error::MemoryStatUnread`]
    /// where `memory.stat` says no `kernel`, which every kernel from 5.18
    /// writes.
    pub fn memory_holding(&self) -> Result<Holding, Error> {
        let MemoryRead { held, stat, path } = self.memory_read()?;
        let kernel = memory_stat::kernel_held(&stat)
            .map_err(|source| Error::MemoryStatUnread { path, source })?;
        Ok(Holding {
            held,
            kernel: kernel.min(held),
        })
    }

    /// `memory.current` less what `memory.stat` says the kernel takes back
    /// ([`memory_stat::reclaimable`]), with that `memory.stat` as read --
    /// the one reckoning of what a group holds, which
    /// [`Group::memory_held`] and [`Group::memory_holding`] both say.
    ///
    /// # Errors
    ///
    /// Those of [`Group::memory_held`].
    fn memory_read(&self) -> Result<MemoryRead, Error> {
        let path = self.0.join("memory.current");
        let current =
            memory_peak::read(&read(&path)?).map_err(|source| Error::Uncounted { path, source })?;
        let path = self.0.join("memory.stat");
        let stat = read(&path)?;
        let reclaimable =
            memory_stat::reclaimable(&stat).map_err(|source| Error::MemoryStatUnread {
                path: path.clone(),
                source,
            })?;
        Ok(MemoryRead {
            held: current.saturating_sub(reclaimable),
            stat,
            path,
        })
    }

    /// What this group and those beneath it may take more, in bytes: its
    /// bound ([`Group::memory_bound`]) less what it holds
    /// ([`Group::memory_held`]), nought where it holds more; none where it
    /// has no bound.
    ///
    /// # Errors
    ///
    /// Those of [`Group::memory_bound`] and [`Group::memory_held`].
    pub fn memory_left(&self) -> Result<Option<u64>, Error> {
        match self.memory_bound()? {
            Some(bound) => self.memory_left_under(bound).map(Some),
            None => Ok(None),
        }
    }

    /// What this group and those beneath it may take more under `bound`,
    /// its `memory.max` as read already ([`bounded`]), in bytes: `bound`
    /// less what it holds ([`Group::memory_held`]), nought where it holds
    /// more -- [`Group::memory_left`]'s one reckoning.
    ///
    /// # Errors
    ///
    /// Those of [`Group::memory_held`].
    pub fn memory_left_under(&self, bound: u64) -> Result<u64, Error> {
        Ok(bound.saturating_sub(self.memory_held()?))
    }

    /// This group removed (`rmdir(2)`): it holds no process and no group.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: `EBUSY` where it still holds a process or a group.
    pub fn removed(self) -> Result<(), Error> {
        std::fs::remove_dir(&self.0).map_err(|source| Error::Io {
            path: self.0,
            what: "removed",
            source,
        })
    }
}

/// `name` as the name of a group beneath another: one part of a path,
/// `.` and `..` aside, without a NUL or a line's end, of up to 255 bytes,
/// as the kernel takes a directory's name and as every line of a list of
/// groups can name it.
///
/// # Errors
///
/// [`Error::Unnamed`] where it is none.
pub fn named(name: &str) -> Result<&str, Error> {
    let fits = !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0', '\n']);
    if fits {
        Ok(name)
    } else {
        Err(Error::Unnamed {
            name: name.to_owned(),
        })
    }
}

/// The count of `key` in the flat-keyed file at `path` -- `cgroup.events`:
/// a line `<key> <count>` each.
fn events(path: &Path, key: &str) -> Result<u64, Error> {
    read(path)?
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(' ')?.parse().ok())
        .ok_or_else(|| Error::Unread {
            path: path.to_path_buf(),
            why: format!("it has no count of `{key}`"),
        })
}

/// The file at `path`, whole.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        what: "read",
        source,
    })
}

/// `value` written to the file at `path` in one write, as the kernel takes
/// a group's file: opened to write, never made -- the hierarchy makes every
/// file of a group itself, and one it did not make is no file of a group.
fn write(path: &Path, value: &str) -> Result<(), Error> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .and_then(|mut file| file.write_all(value.as_bytes()))
        .map_err(|source| Error::Io {
            path: path.to_path_buf(),
            what: "written",
            source,
        })
}

#[cfg(test)]
mod tests {
    //! The group's own files held on a stand-in directory, laid as the
    //! kernel lays them; the kernel's own are `tests/own.rs`'s claims.

    use super::{Error, Group, Hierarchy, Holding, bounded, listed_group};

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (cgroups(7): the unified hierarchy's line of a process's list).
    #[test]
    fn the_unified_hierarchy_s_line_names_the_group() {
        assert_eq!(
            listed_group("0::/user.slice/user-1000.slice/session-2.scope\n"),
            Some("/user.slice/user-1000.slice/session-2.scope")
        );
        assert_eq!(listed_group("1:name=systemd:/x\n0::/y\n"), Some("/y"));
        assert_eq!(listed_group("1:name=systemd:/x\n"), None);
    }

    /// A stand-in hierarchy: `own` is the group `/proc/self/cgroup` names.
    fn stand_in(listed: &str) -> (tempfile::TempDir, Hierarchy) {
        let root = tempfile::tempdir().expect("a directory");
        let hierarchy = Hierarchy {
            mount: root.path().join("groups"),
            processes: root.path().join("processes"),
        };
        std::fs::create_dir_all(hierarchy.processes.join("self")).expect("made");
        std::fs::create_dir_all(hierarchy.mount.join("own")).expect("made");
        std::fs::write(hierarchy.processes.join("self/cgroup"), listed).expect("written");
        (root, hierarchy)
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (the listed path is the group's beneath the mount).
    #[test]
    fn a_process_s_own_group_is_its_listed_path_beneath_the_mount() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        assert_eq!(
            hierarchy.own_group().expect("listed"),
            Group::at(hierarchy.mount.join("own"))
        );
        assert_eq!(
            super::listed_at(&hierarchy.processes.join("self/cgroup")).expect("listed"),
            "/own"
        );
        let (_other, unlisted) = stand_in("1:cpu:/own\n");
        assert!(matches!(
            unlisted.own_group(),
            Err(Error::Ungrouped { path }) if path == unlisted.processes.join("self/cgroup")
        ));
        let (_none, unread) = stand_in("");
        std::fs::remove_file(unread.processes.join("self/cgroup")).expect("removed");
        assert!(matches!(unread.own_group(), Err(Error::Io { .. })));
        assert_eq!(
            Hierarchy::system(),
            Hierarchy {
                mount: "/sys/fs/cgroup".into(),
                processes: "/proc".into(),
            }
        );
    }

    /// Verifies: REQ-SYSCALL-115. Technique: partition. Oracle:
    /// specification (psi.rst: each resource's file of the group; a file
    /// the kernel does not keep, and one its reader refuses, said with the
    /// file).
    #[test]
    fn a_group_s_pressure_is_read_from_the_resource_s_file() {
        use super::pressure::Resource;

        let (_root, hierarchy) = stand_in("0::/own\n");
        let own = Group::at(hierarchy.mount.join("own"));
        std::fs::write(
            own.path().join("io.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=9\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=4\n",
        )
        .expect("laid");
        let totals = own.pressure(Resource::Disk).map(|pressure| {
            (
                pressure.some.map(|some| some.total),
                pressure.full.map(|full| full.total),
            )
        });
        assert_eq!(
            totals.expect("read"),
            (
                Some(std::time::Duration::from_micros(9)),
                Some(std::time::Duration::from_micros(4))
            )
        );
        assert!(matches!(
            own.pressure(Resource::Processor),
            Err(Error::Io { path, what: "read", .. }) if path == own.path().join("cpu.pressure")
        ));
        std::fs::write(own.path().join("memory.pressure"), "full total=1\n").expect("laid");
        let refused = own.pressure(Resource::Memory).expect_err("no shares");
        assert_eq!(
            refused.to_string(),
            format!(
                "{} says no pressure its reader can take",
                own.path().join("memory.pressure").display()
            )
        );
        assert!(matches!(refused, Error::PressureUnread { .. }));
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (a group's name is one part of a path, mkdir(2) and rmdir(2)).
    #[test]
    fn a_group_is_made_beneath_another_by_one_name_and_removed() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        let own = Group::at(hierarchy.mount.join("own"));
        let long = "n".repeat(256);
        for unnamed in ["", ".", "..", "a/b", "a\0b", "a\nb", long.as_str()] {
            assert!(
                matches!(own.made(unnamed), Err(Error::Unnamed { name }) if name == unnamed),
                "{unnamed:?}"
            );
        }
        let made = own.made("step-1").expect("made");
        assert_eq!(made.path(), hierarchy.mount.join("own/step-1"));
        assert!(made.path().is_dir());
        assert!(
            matches!(own.made("step-1"), Err(Error::Io { path, .. }) if path == made.path()),
            "made once"
        );
        made.clone().removed().expect("removed");
        assert!(!made.path().exists());
        assert!(
            matches!(made.removed(), Err(Error::Io { .. })),
            "removed once"
        );
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition and boundary (a name of
    /// 255 bytes and of 256). Oracle: specification (mkdir(2): a name of up
    /// to `NAME_MAX` bytes; a group laid once is found again, never made
    /// twice).
    #[test]
    fn a_group_beneath_another_is_found_where_it_is_and_made_where_it_is_not() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        let own = Group::at(hierarchy.mount.join("own"));
        let longest = "n".repeat(255);
        let made = own.beneath(&longest).expect("made");
        assert_eq!(made.path(), hierarchy.mount.join("own").join(&longest));
        std::fs::write(made.path().join("cgroup.procs"), "7\n").expect("laid");
        let found = own.beneath(&longest).expect("found");
        assert_eq!(found, made);
        assert_eq!(
            found.processes().expect("read"),
            vec![7],
            "found, not made anew"
        );
        assert!(matches!(own.beneath("a/b"), Err(Error::Unnamed { .. })));
        std::fs::write(hierarchy.mount.join("own/file"), "").expect("laid");
        assert!(
            matches!(own.beneath("file"), Err(Error::Io { what: "made", .. })),
            "a file of the name is no group"
        );
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (cgroup-v2.rst: `cgroup.subtree_control` takes a space-separated list
    /// of `+<controller>`; `cpu.weight`, `cpu.max` as `$MAX $PERIOD` with
    /// `max` for none; `cgroup.kill` takes `1`; `cgroup.events` is
    /// flat-keyed).
    #[test]
    fn a_group_is_weighed_limited_killed_and_its_events_read_as_the_kernel_lays_them() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        let own = Group::at(hierarchy.mount.join("own"));
        let at = |file: &str| own.path().join(file);
        let read = |file: &str| std::fs::read_to_string(at(file)).expect("read");
        for file in [
            "cgroup.subtree_control",
            "cpu.weight",
            "cpu.max",
            "cgroup.kill",
        ] {
            std::fs::write(at(file), "").expect("laid");
        }
        own.hand_down_each(&["cpu", "memory", "pids"])
            .expect("written");
        assert_eq!(read("cgroup.subtree_control"), "+cpu +memory +pids");
        own.weigh(1_000).expect("written");
        assert_eq!(read("cpu.weight"), "1000");
        own.limit(super::Ceiling {
            quota: Some(4_800_000),
            period: 100_000,
        })
        .expect("written");
        assert_eq!(read("cpu.max"), "4800000 100000");
        own.limit(super::Ceiling {
            quota: None,
            period: 100_000,
        })
        .expect("written");
        assert_eq!(read("cpu.max"), "max 100000");
        own.kill().expect("written");
        assert_eq!(read("cgroup.kill"), "1");
        assert!(matches!(
            own.populated(),
            Err(Error::Io { what: "read", .. })
        ));
        std::fs::write(at("cgroup.events"), "populated 1\nfrozen 0\n").expect("laid");
        assert!(own.populated().expect("read"));
        std::fs::write(at("cgroup.events"), "frozen 0\npopulated 0\n").expect("laid");
        assert!(!own.populated().expect("read"));
        std::fs::write(at("cgroup.events"), "populated 2\n").expect("laid");
        assert!(matches!(
            own.populated(),
            Err(Error::Unread { why, .. }) if why == "`populated 2` is neither 0 nor 1"
        ));
        std::fs::write(at("cgroup.events"), "frozen 0\n").expect("laid");
        assert!(matches!(
            own.populated(),
            Err(Error::Unread { why, .. }) if why == "it has no count of `populated`"
        ));
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (cgroup-v2.rst: a group's `cgroup.procs` lists its own processes;
    /// those beneath it are in their own groups' lists).
    #[test]
    fn every_process_of_a_group_and_of_those_beneath_it_is_found() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        let own = Group::at(hierarchy.mount.join("own"));
        let below = own.path().join("a/b");
        std::fs::create_dir_all(&below).expect("made");
        std::fs::write(own.path().join("cgroup.procs"), "1\n").expect("laid");
        std::fs::write(own.path().join("a/cgroup.procs"), "").expect("laid");
        std::fs::write(below.join("cgroup.procs"), "2\n3\n").expect("laid");
        let mut found = own.every_process().expect("read");
        found.sort_unstable();
        assert_eq!(found, [1, 2, 3]);
        std::fs::remove_file(below.join("cgroup.procs")).expect("removed");
        assert!(matches!(own.every_process(), Err(Error::Io { .. })));
        let gone = Group::at(hierarchy.mount.join("gone"));
        assert!(matches!(
            gone.every_process(),
            Err(Error::Io { what: "read", path, .. }) if path == hierarchy.mount.join("gone")
        ));
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (cgroups(7): `/proc/<pid>/cgroup` lists a process's groups).
    #[test]
    fn a_process_s_group_is_the_one_its_list_names() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        std::fs::create_dir_all(hierarchy.processes.join("41")).expect("made");
        std::fs::write(hierarchy.processes.join("41/cgroup"), "0::/own/x\n").expect("laid");
        assert_eq!(
            hierarchy.group_of(41).expect("listed"),
            Group::at(hierarchy.mount.join("own/x"))
        );
        assert!(matches!(hierarchy.group_of(42), Err(Error::Io { .. })));
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (each file of cgroup-v2.rst's "Core Interface Files", as the kernel
    /// lays it; a write lands whole in the one file, and none is made where
    /// the kernel laid none).
    #[test]
    fn a_group_s_files_are_read_and_written_as_the_kernel_lays_them() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        let own = Group::at(hierarchy.mount.join("own"));
        let at = |file: &str| own.path().join(file);
        assert!(
            matches!(
                own.admit(4242),
                Err(Error::Io { path, what: "written", source })
                    if path == at("cgroup.procs") && source.kind() == std::io::ErrorKind::NotFound
            ),
            "a file the kernel did not lay is not made"
        );
        assert!(!at("cgroup.procs").exists());
        std::fs::write(at("cgroup.procs"), "1\n").expect("laid");
        own.admit(4242).expect("written");
        assert_eq!(
            std::fs::read_to_string(at("cgroup.procs")).expect("read"),
            "4242"
        );
        std::fs::write(at("cgroup.procs"), "1\n4242\n").expect("laid");
        assert_eq!(own.processes().expect("read"), vec![1, 4242]);
        std::fs::write(at("cgroup.procs"), "1\nx\n").expect("laid");
        assert!(matches!(
            own.processes(),
            Err(Error::Unread { why, .. }) if why == "`x` is no process's ID"
        ));
        std::fs::create_dir(own.path().join("cgroup.subtree_control")).expect("made");
        assert!(matches!(
            own.hand_down("memory"),
            Err(Error::Io { path, .. }) if path == at("cgroup.subtree_control")
        ));
        std::fs::remove_dir(own.path().join("cgroup.subtree_control")).expect("removed");
        assert!(matches!(
            own.has_controller("memory"),
            Err(Error::Io { .. })
        ));
        std::fs::write(at("cgroup.controllers"), "cpu io memory pids\n").expect("laid");
        assert!(own.has_controller("memory").expect("read"));
        assert_eq!(
            own.controllers().expect("read"),
            ["cpu", "io", "memory", "pids"]
        );
        assert!(!own.has_controller("mem").expect("read"));
        std::fs::write(at("cgroup.subtree_control"), "").expect("laid");
        own.hand_down("memory").expect("written");
        assert_eq!(
            std::fs::read_to_string(at("cgroup.subtree_control")).expect("read"),
            "+memory"
        );
        assert!(matches!(own.processor_time(), Err(Error::Io { .. })));
        std::fs::write(at("cpu.stat"), "usage_usec 3\nuser_usec 1\nsystem_usec 2\n").expect("laid");
        assert_eq!(own.processor_time().expect("read").total().as_micros(), 3);
        std::fs::write(at("cpu.stat"), "user_usec 1\n").expect("laid");
        assert!(matches!(
            own.processor_time(),
            Err(Error::ProcessorTimeUnread { path, source }) if path == at("cpu.stat")
                && source.to_string() == "`system_usec` is not given"
        ));
        assert!(
            matches!(own.memory_peak(), Err(Error::Io { .. })),
            "no controller"
        );
        std::fs::write(at("memory.peak"), "4096\n").expect("laid");
        assert_eq!(own.memory_peak().expect("read"), 4096);
        std::fs::write(at("memory.peak"), "max\n").expect("laid");
        assert!(matches!(
            own.memory_peak(),
            Err(Error::MemoryPeakUnread { path, .. }) if path == at("memory.peak")
        ));
        assert!(
            matches!(own.memory_events(), Err(Error::Io { path, what: "read", .. })
                if path == at("memory.events")),
            "no controller"
        );
        std::fs::write(
            at("memory.events"),
            "low 0\nhigh 0\nmax 7\noom 2\noom_kill 1\noom_group_kill 0\n",
        )
        .expect("laid");
        let events = own.memory_events().expect("read");
        assert_eq!((events.max, events.oom, events.oom_kill), (7, 2, 1));
        std::fs::write(at("memory.events"), "oom 0\noom_kill 0\n").expect("laid");
        assert!(matches!(
            own.memory_events(),
            Err(Error::MemoryEventsUnread { path, source }) if path == at("memory.events")
                && source.to_string() == "it says no `low` as one count, once"
        ));
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (an error says where and what could not be done; what the kernel
    /// said is its source, said once).
    #[test]
    fn what_cannot_be_had_says_where_and_what_the_kernel_said() {
        let error = Error::Io {
            path: "/sys/fs/cgroup/x/cgroup.procs".into(),
            what: "written",
            source: std::io::Error::from_raw_os_error(libc::EACCES),
        };
        assert_eq!(
            error.to_string(),
            "/sys/fs/cgroup/x/cgroup.procs could not be written"
        );
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("Permission denied (os error 13)".to_owned())
        );
        let unread = Error::Unread {
            path: "/sys/fs/cgroup/x/cgroup.procs".into(),
            why: "`x` is no process's ID".to_owned(),
        };
        assert_eq!(
            unread.to_string(),
            "/sys/fs/cgroup/x/cgroup.procs: `x` is no process's ID"
        );
        let root = tempfile::tempdir().expect("a directory");
        let group = Group::at(root.path());
        std::fs::write(
            root.path().join("cpu.stat"),
            "user_usec 1
",
        )
        .expect("laid");
        std::fs::write(
            root.path().join("memory.peak"),
            "max
",
        )
        .expect("laid");
        let processor = group.processor_time().expect_err("refused");
        assert_eq!(
            processor.to_string(),
            format!(
                "{} says no processor time its reader can take",
                root.path().join("cpu.stat").display()
            )
        );
        assert_eq!(
            std::error::Error::source(&processor).map(ToString::to_string),
            Some("`system_usec` is not given".to_owned())
        );
        let peak = group.memory_peak().expect_err("refused");
        assert_eq!(
            peak.to_string(),
            format!(
                "{} says no peak its reader can take",
                root.path().join("memory.peak").display()
            )
        );
        assert_eq!(
            std::error::Error::source(&peak).map(ToString::to_string),
            Some("`max\\n` is no count of bytes on a line of its own".to_owned())
        );
        std::fs::write(root.path().join("memory.events"), "oom_kill 1\n").expect("laid");
        let events = group.memory_events().expect_err("refused");
        assert_eq!(
            events.to_string(),
            format!(
                "{} says no counts of memory events its reader can take",
                root.path().join("memory.events").display()
            )
        );
        assert_eq!(
            std::error::Error::source(&events).map(ToString::to_string),
            Some("it says no `low` as one count, once".to_owned())
        );
        assert_eq!(
            Error::Ungrouped {
                path: "/proc/self/cgroup".into()
            }
            .to_string(),
            "/proc/self/cgroup names no group of the unified hierarchy: it has no line `0::<path>`"
        );
        assert_eq!(
            Error::Unnamed {
                name: "..".to_owned()
            }
            .to_string(),
            "`..` names no group beneath another: a group's name is one part of a path of up \
             to 255 bytes, without a NUL or a line's end, never `.` or `..`"
        );
    }

    /// `group` laid bound at `max`, holding `current`, its `memory.stat`
    /// `stat`.
    fn memory(group: &std::path::Path, max: &str, current: u64, stat: &str) {
        std::fs::create_dir_all(group).expect("made");
        std::fs::write(group.join("memory.max"), format!("{max}\n")).expect("written");
        std::fs::write(group.join("memory.current"), format!("{current}\n")).expect("written");
        std::fs::write(group.join("memory.stat"), stat).expect("written");
    }

    /// Verifies: REQ-SYSCALL-7. Technique: scenario (atomos-build17's gate
    /// slice at 2026-12-27T03:24:02Z under `user.slice`'s bound, as QA's
    /// recorder kept it), partition (page cache and reclaimable slab; no
    /// bound; more held than the bound). Oracle: specification
    /// (cgroup-v2.rst, "memory.max", "memory.current", "memory.stat"): what
    /// a group has left is its bound less what it holds beside the file
    /// pages on its reclaim lists and its reclaimable slab.
    #[test]
    fn what_a_group_has_left_is_its_bound_less_what_the_kernel_cannot_take_back() {
        let at = tempfile::tempdir().expect("a directory");
        let gate = Group::at(at.path().join("gate.slice"));
        memory(
            gate.path(),
            "243223302144",
            242_598_453_248,
            "anon 241747058688\nfile 38965248\nkernel 810414080\nshmem 0\n\
             inactive_anon 113116106752\nactive_anon 128630951936\n\
             inactive_file 16338944\nactive_file 18542592\nunevictable 0\n\
             slab_reclaimable 194557800\n",
        );
        assert_eq!(gate.memory_held().expect("read"), 242_369_013_912);
        // Of it, the kernel's for the group: its `kernel` less the
        // reclaimable slab, read from the same files.
        assert_eq!(
            gate.memory_holding().expect("read"),
            Holding {
                held: 242_369_013_912,
                kernel: 810_414_080 - 194_557_800,
            }
        );
        let left = gate.memory_left().expect("read").expect("bound");
        assert_eq!(left, 854_288_232);
        assert!(
            ((814 << 20)..(815 << 20)).contains(&left),
            "814 MiB fit, 815 not"
        );
        // Page cache and reclaimable slab are taken back.
        let cache = Group::at(at.path().join("cache"));
        memory(
            cache.path(),
            "1000",
            1000,
            "anon 150\nfile 800\nactive_file 300\ninactive_file 500\nshmem 0\n\
             slab_reclaimable 50\n",
        );
        assert_eq!(cache.memory_left().expect("read"), Some(850));
        // No bound; more held than the bound.
        let free = Group::at(at.path().join("free"));
        memory(
            free.path(),
            "max",
            5,
            "active_file 0\ninactive_file 0\nslab_reclaimable 0\n",
        );
        assert_eq!(free.memory_bound().expect("read"), None);
        assert_eq!(free.memory_left().expect("read"), None);
        let full = Group::at(at.path().join("full"));
        memory(
            full.path(),
            "4",
            9,
            "active_file 1\ninactive_file 0\nslab_reclaimable 0\n",
        );
        assert_eq!(full.memory_left().expect("read"), Some(0));
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition, fault-injection.
    /// Oracle: specification (cgroup-v2.rst, "memory.stat"): the kernel's
    /// share is never more than what the group holds, and a file that says
    /// neither is named.
    #[test]
    fn the_kernel_s_share_of_a_group_is_within_what_it_holds_and_else_named() {
        let at = tempfile::tempdir().expect("a directory");
        let group = Group::at(at.path().join("g"));
        // All of its memory the kernel's, the page cache taken back first.
        memory(
            group.path(),
            "max",
            100,
            "kernel 90\nactive_file 20\ninactive_file 0\nslab_reclaimable 0\n",
        );
        assert_eq!(
            group.memory_holding().expect("read"),
            Holding {
                held: 80,
                kernel: 80
            }
        );
        let stat = group.path().join("memory.stat");
        for (written, key) in [
            (
                "active_file 0\ninactive_file 0\nslab_reclaimable 0\n",
                "kernel",
            ),
            ("kernel 1\n", "active_file"),
        ] {
            std::fs::write(&stat, written).expect("written");
            assert!(
                matches!(
                    group.memory_holding(),
                    Err(Error::MemoryStatUnread { ref path, ref source })
                        if *path == stat && source.to_string().contains(key)
                ),
                "{written:?}"
            );
        }
        std::fs::write(group.path().join("memory.current"), "max\n").expect("written");
        assert!(matches!(
            group.memory_holding(),
            Err(Error::Uncounted { path, .. }) if path == group.path().join("memory.current")
        ));
        std::fs::write(group.path().join("memory.current"), "1\n").expect("written");
        std::fs::remove_file(&stat).expect("removed");
        assert!(matches!(group.memory_holding(), Err(Error::Io { .. })));
        std::fs::remove_file(group.path().join("memory.current")).expect("removed");
        assert!(matches!(group.memory_holding(), Err(Error::Io { .. })));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SYSCALL-7. Technique: property (any count of each
        /// figure, the kernel's written or not). Oracle: specification: what
        /// a group holds is one reckoning -- the admission's
        /// [`Group::memory_held`] is the System Monitor's
        /// [`Holding::held`] wherever both read, and the held figure reads
        /// wherever the kernel's share alone is missing.
        #[test]
        fn what_a_group_holds_is_one_reckoning_for_both_readers(
            current in 0..u64::MAX / 4,
            file in 0..u64::MAX / 4,
            slab in 0..u64::MAX / 4,
            kernel in proptest::option::of(0..u64::MAX / 4),
        ) {
            let at = tempfile::tempdir().expect("a directory");
            let group = Group::at(at.path().join("g"));
            let kernel_line = kernel.map_or_else(String::new, |k| format!("kernel {k}\n"));
            memory(
                group.path(),
                "max",
                current,
                &format!(
                    "{kernel_line}active_file {file}\ninactive_file 0\nslab_reclaimable {slab}\n"
                ),
            );
            let held = group.memory_held().expect("read");
            match group.memory_holding() {
                Ok(holding) => {
                    proptest::prop_assert!(kernel.is_some());
                    proptest::prop_assert_eq!(holding.held, held);
                }
                Err(error) => {
                    // Only the kernel's share, unwritten, is missing.
                    let stat_unread = matches!(error, Error::MemoryStatUnread { .. });
                    proptest::prop_assert!(kernel.is_none() && stat_unread);
                }
            }
        }
    }

    /// Verifies: REQ-SYSCALL-7. Technique: fault-injection. Oracle:
    /// specification: a file of a group's memory that cannot be read or
    /// says nothing its reader takes is named, never taken for room.
    #[test]
    fn a_memory_file_that_cannot_be_read_or_says_nothing_is_named() {
        let at = tempfile::tempdir().expect("a directory");
        let group = Group::at(at.path().join("g"));
        memory(group.path(), "64", 8, "anon 1\nfile 2\n");
        let stat = group.path().join("memory.stat");
        let unread = "it says no `active_file` as one count of bytes";
        assert!(matches!(
            group.memory_left(),
            Err(Error::MemoryStatUnread { path, source })
                if path == stat && source.to_string() == unread
        ));
        std::fs::write(group.path().join("memory.current"), "max\n").expect("written");
        assert!(matches!(
            group.memory_left(),
            Err(Error::Uncounted { path, .. }) if path == group.path().join("memory.current")
        ));
        std::fs::write(group.path().join("memory.max"), "sixty\n").expect("written");
        assert!(matches!(
            group.memory_bound(),
            Err(Error::Uncounted { path, .. }) if path == group.path().join("memory.max")
        ));
        std::fs::remove_file(group.path().join("memory.max")).expect("removed");
        assert!(matches!(
            group.memory_left(),
            Err(Error::Io { what: "read", .. })
        ));
    }

    /// `group` laid as the kernel lays a group: handed the memory
    /// controller with `max` as its `memory.max` where `max` is some -- the
    /// root of a hierarchy, too, lists it, but has no `memory.max` --, and
    /// handed only others where it is none.
    fn laid(group: &std::path::Path, max: Option<&str>) {
        std::fs::create_dir_all(group).expect("made");
        let controllers = if max.is_some() {
            "cpuset cpu io memory pids\n"
        } else {
            "cpu io pids\n"
        };
        std::fs::write(group.join("cgroup.controllers"), controllers).expect("written");
        if let Some(max) = max {
            std::fs::write(group.join("memory.max"), format!("{max}\n")).expect("written");
        }
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition (bounds at the group
    /// and above it; `max`; a group handed no memory controller; the
    /// machine's root, without `memory.max`). Oracle: specification
    /// (cgroup-v2.rst, "memory.max": a group's processes are held to every
    /// bound above them; the file "exists on non-root cgroups").
    #[test]
    fn every_bound_from_the_group_to_the_root_is_read_the_nearest_first() {
        let at = tempfile::tempdir().expect("a directory");
        let mount = at.path().join("groups");
        let user = mount.join("user.slice");
        let account = user.join("user-1036.slice");
        let manager = account.join("user@1036.service");
        let gate = manager.join("gate.slice");
        let run = gate.join("run.service");
        laid(&mount, None);
        std::fs::write(mount.join("cgroup.controllers"), "cpu io memory pids\n").expect("root");
        laid(&user, Some("243223302144"));
        laid(&account, Some("max"));
        laid(&manager, Some("max"));
        laid(&gate, Some("256736296140"));
        laid(&run, Some("max"));
        let listed = "/user.slice/user-1036.slice/user@1036.service/gate.slice/run.service";
        assert_eq!(
            bounded(&mount, listed).expect("read"),
            vec![
                (Group::at(&gate), 256_736_296_140),
                (Group::at(&user), 243_223_302_144),
            ],
            "the root, without memory.max, binds nothing"
        );
        // A group the memory controller is not handed down to has no
        // memory files, and binds nothing; those above it still do.
        std::fs::remove_file(run.join("memory.max")).expect("removed");
        laid(&run, None);
        assert_eq!(
            bounded(&mount, listed).expect("read"),
            vec![
                (Group::at(&gate), 256_736_296_140),
                (Group::at(&user), 243_223_302_144),
            ]
        );
        assert_eq!(
            bounded(&mount, "/").expect("read"),
            Vec::new(),
            "the machine's root alone"
        );
    }

    /// Verifies: REQ-SYSCALL-7. Technique: scenario (a container's
    /// processes in the root of their control-group namespace, its own
    /// group bounded on the machine). Oracle: specification (cgroups(7),
    /// "Cgroup namespaces": a namespace's root is listed as `/`, and the
    /// hierarchy mounted in it shows the group the namespace was made in):
    /// the namespace's root, at the mount, is a group of the machine's, and
    /// its bound is read.
    #[test]
    fn the_root_of_a_control_group_namespace_is_a_bounded_group() {
        let at = tempfile::tempdir().expect("a directory");
        let mount = at.path().join("groups");
        laid(&mount, Some("8589934592"));
        let inner = mount.join("inner.scope");
        laid(&inner, Some("max"));
        let namespace = bounded(&mount, "/").expect("read");
        assert_eq!(namespace, vec![(Group::at(&mount), 8_589_934_592)]);
        assert_eq!(
            namespace[0].0.path().as_os_str(),
            mount.as_os_str(),
            "the mount itself, as written"
        );
        assert_eq!(
            bounded(&mount, "/inner.scope").expect("read"),
            vec![(Group::at(&mount), 8_589_934_592)],
            "a group below the namespace's root is held to it"
        );
        // Bounded no tighter than `max`, it binds nothing.
        laid(&mount, Some("max"));
        assert_eq!(bounded(&mount, "/").expect("read"), Vec::new());
    }

    /// Verifies: REQ-SYSCALL-7. Technique: decision table (each file a
    /// group's bound is read from gone or saying no count, at the group,
    /// above it and at the mount; a path that climbs or names `.`).
    /// Oracle: specification: a bound that cannot be read is an error
    /// naming its file, never taken for none.
    #[test]
    fn a_bound_that_cannot_be_read_is_named_and_never_taken_for_none() {
        let at = tempfile::tempdir().expect("a directory");
        let mount = at.path().join("groups");
        let slice = mount.join("gate.slice");
        let run = slice.join("run.scope");
        laid(&mount, None);
        laid(&slice, Some("1073741824"));
        laid(&run, Some("max"));
        let listed = "/gate.slice/run.scope";
        assert_eq!(
            bounded(&mount, listed).expect("read"),
            vec![(Group::at(&slice), 1 << 30)]
        );
        let io = |error: Error| match error {
            Error::Io { path, what, .. } => Some((path, what)),
            _ => None,
        };
        // The memory controller handed to a group whose memory.max is gone,
        // at the group itself and above it.
        for group in [&run, &slice] {
            let max = group.join("memory.max");
            let was = std::fs::read_to_string(&max).expect("read");
            std::fs::remove_file(&max).expect("removed");
            assert_eq!(
                io(bounded(&mount, listed).expect_err("unread")),
                Some((max.clone(), "read"))
            );
            std::fs::write(&max, was).expect("written");
        }
        // A bound that is no count.
        std::fs::write(run.join("memory.max"), "sixty\n").expect("written");
        assert!(matches!(
            bounded(&mount, listed),
            Err(Error::Uncounted { path, .. }) if path == run.join("memory.max")
        ));
        std::fs::write(run.join("memory.max"), "max\n").expect("written");
        // A group whose list of controllers cannot be read: one gone, or
        // never there, as a stale or foreign path names it.
        std::fs::remove_file(slice.join("cgroup.controllers")).expect("removed");
        assert_eq!(
            io(bounded(&mount, listed).expect_err("unread")),
            Some((slice.join("cgroup.controllers"), "read"))
        );
        laid(&slice, Some("1073741824"));
        assert_eq!(
            io(bounded(&mount, "/gone.scope").expect_err("unread")),
            Some((mount.join("gone.scope/cgroup.controllers"), "read"))
        );
        // The mount's own list.
        std::fs::remove_file(mount.join("cgroup.controllers")).expect("removed");
        assert_eq!(
            io(bounded(&mount, listed).expect_err("unread")),
            Some((mount.join("cgroup.controllers"), "read"))
        );
        laid(&mount, None);
        // A mount that names the memory controller and whose memory.max
        // cannot be read for another cause than its absence.
        std::fs::write(mount.join("cgroup.controllers"), "memory\n").expect("written");
        std::fs::create_dir(mount.join("memory.max")).expect("a directory in its place");
        assert!(matches!(
            bounded(&mount, listed),
            Err(Error::Io { path, what: "read", source })
                if path == mount.join("memory.max")
                    && source.kind() != std::io::ErrorKind::NotFound
        ));
        for climbs in [
            "/gate.slice/../gate.slice",
            "/gate.slice/./run.scope",
            "../x",
        ] {
            let error = bounded(&mount, climbs).expect_err("climbs");
            assert_eq!(
                error.to_string(),
                format!(
                    "`{climbs}` names no group beneath the hierarchy's mount: a part of it \
                     climbs (`..`) or names the current directory (`.`)"
                )
            );
        }
    }

    /// One group's state, as a property case lays it.
    #[derive(Debug, Clone, Copy)]
    enum Laid {
        /// Handed no memory controller.
        Uncontrolled,
        /// Handed it, bound at `max`.
        Unbounded,
        /// Handed it, bound at so many bytes.
        Bounded(u64),
        /// Handed it, its `memory.max` gone.
        Gone,
        /// Handed it, its `memory.max` no count.
        Garbled,
    }

    fn a_laid() -> impl proptest::strategy::Strategy<Value = Laid> {
        use proptest::prelude::*;
        prop_oneof![
            Just(Laid::Uncontrolled),
            Just(Laid::Unbounded),
            any::<u64>().prop_map(Laid::Bounded),
            Just(Laid::Gone),
            Just(Laid::Garbled),
        ]
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SYSCALL-7. Technique: property (a chain of one to
        /// six groups below the machine's root, each in any state).
        /// Oracle: specification: the bounds are read exactly where every
        /// group's bound can be read, and are then those of the bounded
        /// groups, the nearest first.
        #[test]
        fn the_bounds_are_read_exactly_where_every_bound_can_be(
            chain in proptest::collection::vec(a_laid(), 1..7),
        ) {
            let at = tempfile::tempdir().expect("a directory");
            let mount = at.path().join("groups");
            laid(&mount, None);
            std::fs::write(mount.join("cgroup.controllers"), "memory\n").expect("root");
            let mut path = mount.clone();
            let mut expected = Vec::new();
            let mut readable = true;
            for (depth, state) in chain.iter().enumerate() {
                path.push(format!("g{depth}"));
                match state {
                    Laid::Uncontrolled => laid(&path, None),
                    Laid::Unbounded => laid(&path, Some("max")),
                    Laid::Bounded(bytes) => {
                        laid(&path, Some(&bytes.to_string()));
                        expected.push((Group::at(&path), *bytes));
                    }
                    Laid::Gone => {
                        laid(&path, Some("max"));
                        std::fs::remove_file(path.join("memory.max")).expect("removed");
                        readable = false;
                    }
                    Laid::Garbled => {
                        laid(&path, Some("lots"));
                        readable = false;
                    }
                }
            }
            expected.reverse();
            let listed = path
                .strip_prefix(&mount)
                .expect("below")
                .display()
                .to_string();
            let read = bounded(&mount, &format!("/{listed}"));
            if readable {
                proptest::prop_assert_eq!(read.expect("read"), expected);
            } else {
                proptest::prop_assert!(read.is_err());
            }
        }
    }
}
