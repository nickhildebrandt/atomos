// SPDX-License-Identifier: Apache-2.0

//! The kernel's control groups, version 2 (the unified hierarchy, the
//! kernel's `Documentation/admin-guide/cgroup-v2.rst`): the group a process
//! is in, a group made beneath another and removed, a process moved into
//! one, the controllers one hands down, and what the kernel accounts to
//! one -- the one reader of `cpu.stat` ([`cpu_stat`]) and `memory.peak`
//! ([`memory_peak`]) in atomos (the coordinator's ruling of 2026-12-23 and
//! cioneworld's of 2026-12-24: every crate that reads them reads them
//! here, the CI's driver among them, which links no atomos-syscall). The
//! CI's driver still makes, moves and watches its tests' groups by its
//! own `control_groups` module: the two are merged onto this one by block
//! cirust7, item 8 (the coordinator's ruling of 2026-12-24), until which
//! the group operations have two implementations.
//!
//! Each is a file of the hierarchy's, read or written whole through the
//! standard library, as [`crate::locked`]'s are: no call here is a system
//! call of its own, and none is `unsafe`.

pub mod cpu_stat;
pub mod memory_peak;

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
    /// A name that cannot name a group beneath another.
    #[error(
        "`{name}` names no group beneath another: a group's name is one part of a path, never \
         `.` or `..`"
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
        let path = self.processes.join("self").join("cgroup");
        let listed = read(&path)?;
        listed_group(&listed)
            .map(|group| Group::at(self.mount.join(group.trim_start_matches('/'))))
            .ok_or(Error::Ungrouped { path })
    }
}

/// The path of the group of the unified hierarchy in a process's list of
/// groups (`/proc/<pid>/cgroup`, cgroups(7)): its line `0::<path>`, the
/// path from the hierarchy's root.
#[must_use]
pub fn listed_group(listed: &str) -> Option<&str> {
    listed.lines().find_map(|line| line.strip_prefix("0::"))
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
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(Error::Unnamed {
                name: name.to_owned(),
            });
        }
        let path = self.0.join(name);
        std::fs::create_dir(&path).map_err(|source| Error::Io {
            path: path.clone(),
            what: "made",
            source,
        })?;
        Ok(Self(path))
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
        let listed = read(&self.0.join("cgroup.controllers"))?;
        Ok(listed.split_whitespace().any(|named| named == controller))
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

    use super::{Error, Group, Hierarchy, listed_group};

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

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (a group's name is one part of a path, mkdir(2) and rmdir(2)).
    #[test]
    fn a_group_is_made_beneath_another_by_one_name_and_removed() {
        let (_root, hierarchy) = stand_in("0::/own\n");
        let own = Group::at(hierarchy.mount.join("own"));
        for unnamed in ["", ".", "..", "a/b"] {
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
            "`..` names no group beneath another: a group's name is one part of a path, never \
             `.` or `..`"
        );
    }
}
