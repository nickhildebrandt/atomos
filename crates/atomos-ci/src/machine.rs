// SPDX-License-Identifier: Apache-2.0

//! The machine a run is on: the cores and the memory it may use, as the
//! kernel says them -- the processors this process may run on and the
//! limits of its control group included -- and the key its times are kept
//! under. Nothing here assumes a machine: the same run fits a laptop of 8
//! cores and a build VM of 64, only slower (the owner, 2026-12-20).

use std::path::{Path, PathBuf};

use atomos_syscall_process::control_group::{self, Group};

/// What a run may use of the machine: what its plan is made for, which its
/// events open with ([`crate::evidence::Opening`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Machine {
    /// The cores: a token of the jobserver each.
    pub cores: usize,
    /// The memory, in bytes: the machine's, or its control group's limit
    /// where that is less.
    pub memory: u64,
    /// The key its times are kept under: its host name, as the kernel
    /// says it (decision 0200). The state directory it names a directory
    /// of is the machine's own (the XDG Base Directory specification's
    /// `XDG_STATE_HOME`, not portable between machines), and a name is no
    /// secret, as its ID is (machine-id(5)); a host renamed starts a history
    /// afresh.
    pub key: String,
}

/// Where a run is told otherwise than the kernel says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Told {
    /// `ATOMOS_CI_CORES`: the cores, exactly.
    pub cores: Option<String>,
    /// `CARGO_BUILD_JOBS`: at most so many, as cargo itself takes it.
    pub cargo_jobs: Option<String>,
}

impl Told {
    /// What the environment tells.
    #[must_use]
    pub fn from_environment() -> Self {
        let read = |name| {
            std::env::var(name)
                .ok()
                .filter(|value: &String| !value.is_empty())
        };
        Self {
            cores: read("ATOMOS_CI_CORES"),
            cargo_jobs: read("CARGO_BUILD_JOBS"),
        }
    }
}

/// Why the machine could not be measured.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A number told that is no count of cores.
    #[error("{name}={value} is no number of cores, one or more")]
    Cores {
        /// The variable.
        name: &'static str,
        /// What it said.
        value: String,
    },
    /// The kernel's account of the memory could not be read.
    #[error("the machine's memory could not be read from {path}")]
    Memory {
        /// The file.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The kernel's account of the memory is not as the kernel writes it.
    #[error("{path} is not the kernel's account of the memory")]
    MalformedMemory {
        /// The file.
        path: String,
        /// What its one reader refused.
        #[source]
        source: atomos_syscall_process::meminfo::Error,
    },
    /// The kernel's account of the memory says no total.
    #[error("{path} says no MemTotal")]
    NoTotal {
        /// The file.
        path: String,
    },
    /// The memory bounds of the run's control group could not be read: a
    /// bound unread is never taken for none.
    #[error("the memory bounds of the run's control group could not be read")]
    Bounds(#[source] control_group::Error),
    /// The machine's host name could not be read.
    #[error("the machine's host name could not be read from {path}")]
    Hostname {
        /// The file.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The machine's host name is none a directory may be named: its
    /// times are kept under it.
    #[error(
        "{path} says {name:?}, which is no host name (RFC 1123) to keep the machine's times under"
    )]
    NoHostname {
        /// The file.
        path: String,
        /// What it says.
        name: String,
    },
}

/// The cores a run may use: `told.cores` where it says, or else the
/// processors this process may run on as the standard library counts them
/// -- its affinity and its control group's CPU quota -- `available`, and
/// no more than `told.cargo_jobs` where that says less.
///
/// # Errors
///
/// A count told that is no number of one or more.
pub fn cores(told: &Told, available: usize) -> Result<usize, Error> {
    let number = |name: &'static str, value: &String| {
        value
            .parse::<usize>()
            .ok()
            .filter(|cores| *cores > 0)
            .ok_or_else(|| Error::Cores {
                name,
                value: value.clone(),
            })
    };
    if let Some(value) = &told.cores {
        return number("ATOMOS_CI_CORES", value);
    }
    let available = available.max(1);
    match &told.cargo_jobs {
        Some(value) => Ok(number("CARGO_BUILD_JOBS", value)?.min(available)),
        None => Ok(available),
    }
}

/// The memory the kernel manages, in bytes: `MemTotal` of its account at
/// `meminfo` -- `/proc/meminfo` -- read by the file's one parser
/// (`atomos_syscall_process::meminfo`).
///
/// # Errors
///
/// [`Error::Memory`] for a file that cannot be read,
/// [`Error::MalformedMemory`] for one the kernel does not write, and
/// [`Error::NoTotal`] for one that says no `MemTotal`.
pub fn total_memory(meminfo: &Path) -> Result<u64, Error> {
    let path = meminfo.display().to_string();
    let written = std::fs::read(meminfo).map_err(|source| Error::Memory {
        path: path.clone(),
        source,
    })?;
    atomos_syscall_process::meminfo::read(&written)
        .map_err(|source| Error::MalformedMemory {
            path: path.clone(),
            source,
        })?
        .total()
        .ok_or(Error::NoTotal { path })
}

/// Where this process lies among the control groups, as a kernel's files
/// say it: its group, and every memory bound it is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// Its group's path from the hierarchy's root, as its list of groups
    /// gives it: `/` for the root of its control-group namespace.
    pub listed: String,
    /// Its group's directory under the hierarchy's mount.
    pub group: PathBuf,
    /// The bounds of its group and of every group above it, the nearest
    /// first, each in bytes ([`control_group::bounded`]).
    pub bounds: Vec<(Group, u64)>,
}

impl Placement {
    /// The tightest of its bounds; none where none is set.
    #[must_use]
    pub fn limit(&self) -> Option<u64> {
        self.bounds.iter().map(|(_, bound)| *bound).min()
    }
}

/// The placement of the group `listed` names -- a path from the root of
/// the hierarchy mounted at `kernel.groups`, as a list of groups gives it
/// ([`control_group::listed_group`]) -- and the bounds it is held to.
///
/// # Errors
///
/// What [`control_group::bounded`] meets: a bound that cannot be read is
/// never taken for none.
pub fn placement(kernel: &Kernel, listed: &str) -> Result<Placement, control_group::Error> {
    let bounds = control_group::bounded(&kernel.groups, listed)?;
    let own = listed.trim_start_matches('/');
    let group = if own.is_empty() {
        kernel.groups.clone()
    } else {
        kernel.groups.join(own)
    };
    Ok(Placement {
        listed: listed.to_owned(),
        group,
        bounds,
    })
}

/// This process's placement, by its list of groups, `kernel.cgroup`
/// ([`control_group::listed_at`]), and
/// [`placement`].
///
/// # Errors
///
/// [`control_group::Error::Io`] where the list cannot be read,
/// [`control_group::Error::Ungrouped`] where it has no line `0::`, and
/// those of [`placement`].
pub fn placed(kernel: &Kernel) -> Result<Placement, control_group::Error> {
    placement(kernel, &control_group::listed_at(&kernel.cgroup)?)
}

/// The key of the machine the kernel names `name`: the name, in lower case
/// as host names compare, where it is one RFC 1123 allows -- labels of
/// letters, digits and hyphens, none empty, none beginning or ending with a
/// hyphen, separated by dots, 253 characters at most -- and so one
/// directory's name, never `.`, `..` or a path.
#[must_use]
pub fn key(name: &str) -> Option<String> {
    let name = name.trim_end_matches('\n');
    atomos_dns::name::host(name)
        .is_ok()
        .then(|| name.to_ascii_lowercase())
}

/// The key of the machine whose host name `kernel`'s files say ([`key`]):
/// what its times are kept under, read alone where nothing else of the
/// machine is asked -- the daily check of the absolute budgets' record
/// (`crate::budgets::record`).
///
/// # Errors
///
/// A host name that cannot be read, or is none a directory may be named.
pub fn key_of(kernel: &Kernel) -> Result<String, Error> {
    let path = kernel.hostname.display().to_string();
    let name = std::fs::read_to_string(&kernel.hostname).map_err(|source| Error::Hostname {
        path: path.clone(),
        source,
    })?;
    key(&name).ok_or_else(|| Error::NoHostname {
        path,
        name: name.trim_end_matches('\n').to_owned(),
    })
}

/// Where the kernel says what a machine has: its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kernel {
    /// `/proc/meminfo`.
    pub meminfo: PathBuf,
    /// `/proc/self/cgroup`.
    pub cgroup: PathBuf,
    /// The root of the control groups, `/sys/fs/cgroup`.
    pub groups: PathBuf,
    /// `/proc/sys/kernel/hostname`, the machine's name.
    pub hostname: PathBuf,
    /// `/proc`, where each process's files are.
    pub processes: PathBuf,
}

impl Kernel {
    /// The files of the kernel this process runs on.
    #[must_use]
    pub fn this() -> Self {
        Self {
            meminfo: PathBuf::from("/proc/meminfo"),
            cgroup: PathBuf::from("/proc/self/cgroup"),
            groups: PathBuf::from("/sys/fs/cgroup"),
            hostname: PathBuf::from("/proc/sys/kernel/hostname"),
            processes: PathBuf::from("/proc"),
        }
    }
}

/// This machine, as the kernel says it and `told` amends it.
///
/// # Errors
///
/// A count told that is no number, or a kernel whose memory or memory
/// bounds cannot be read.
pub fn measured(told: &Told) -> Result<Machine, Error> {
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    measured_by(told, available, &Kernel::this())
}

/// The machine `kernel`'s files say, `available` cores to this process,
/// as `told` amends it.
///
/// # Errors
///
/// A count told that is no number, memory the files do not say, or a
/// memory bound of its control groups that cannot be read.
pub fn measured_by(told: &Told, available: usize, kernel: &Kernel) -> Result<Machine, Error> {
    let total = total_memory(&kernel.meminfo)?;
    let memory = placed(kernel)
        .map_err(Error::Bounds)?
        .limit()
        .map_or(total, |limit| limit.min(total));
    let key = key_of(kernel)?;
    Ok(Machine {
        cores: cores(told, available)?,
        memory,
        key,
    })
}

#[cfg(test)]
mod tests {
    use super::{Kernel, Told, cores, key, measured, measured_by, placed, placement};

    fn told(cores: Option<&str>, cargo_jobs: Option<&str>) -> Told {
        Told {
            cores: cores.map(str::to_owned),
            cargo_jobs: cargo_jobs.map(str::to_owned),
        }
    }

    #[test]
    fn the_cores_are_the_machine_s_unless_told() {
        assert_eq!(cores(&told(None, None), 64).ok(), Some(64));
        assert_eq!(cores(&told(None, None), 0).ok(), Some(1), "one at least");
        assert_eq!(cores(&told(None, Some("6")), 16).ok(), Some(6));
        assert_eq!(
            cores(&told(None, Some("48")), 8).ok(),
            Some(8),
            "never more than there are"
        );
        assert_eq!(
            cores(&told(Some("100"), Some("6")), 8).ok(),
            Some(100),
            "told exactly"
        );
        for wrong in ["0", "-1", "many"] {
            assert_eq!(
                cores(&told(Some(wrong), None), 8).map_err(|error| error.to_string()),
                Err(format!(
                    "ATOMOS_CI_CORES={wrong} is no number of cores, one or more"
                ))
            );
        }
        assert!(cores(&told(None, Some("x")), 8).is_err());
    }

    /// The files of a kernel under `at`: its groups' root handed the
    /// memory controller, as a machine's is, and without a `memory.max` of
    /// its own.
    fn kernel_in(at: &std::path::Path) -> Kernel {
        let groups = at.join("groups");
        std::fs::create_dir_all(&groups).expect("made");
        std::fs::write(groups.join("cgroup.controllers"), "cpu io memory pids\n").expect("written");
        Kernel {
            meminfo: at.join("meminfo"),
            cgroup: at.join("cgroup"),
            groups,
            hostname: at.join("hostname"),
            processes: at.join("processes"),
        }
    }

    /// The group `path` under `kernel`'s root, handed the memory controller
    /// and bound at `max`.
    fn laid(kernel: &Kernel, path: &str, max: &str) {
        let group = kernel.groups.join(path);
        std::fs::create_dir_all(&group).expect("made");
        std::fs::write(group.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
        std::fs::write(group.join("memory.max"), format!("{max}\n")).expect("written");
    }

    /// Verifies: REQ-CI-353, REQ-CI-641. Technique: partition (a bound at
    /// the group, above it, both; none; no group of the unified hierarchy named; a
    /// bound that cannot be read). Oracle: specification: the tightest
    /// bound of the group and those above it, none where none is set, and
    /// a list or a bound that cannot be read an error naming its file,
    /// never "no bound".
    #[test]
    fn the_tightest_limit_of_the_group_and_those_above_it_holds() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let kernel = kernel_in(at.path());
        laid(&kernel, "user.slice", "17179869184");
        laid(&kernel, "user.slice/session.scope", "max");
        let listed = "/user.slice/session.scope";
        let limit = |listed| placement(&kernel, listed).map(|placed| placed.limit());
        assert_eq!(limit(listed).expect("read"), Some(17_179_869_184));
        laid(&kernel, "user.slice/session.scope", "8589934592");
        assert_eq!(limit(listed).expect("read"), Some(8_589_934_592));
        let placed_in = placement(&kernel, listed).expect("read");
        assert_eq!(
            (placed_in.listed.as_str(), placed_in.group.as_path()),
            (
                listed,
                kernel.groups.join("user.slice/session.scope").as_path()
            )
        );
        assert_eq!(
            placed_in
                .bounds
                .into_iter()
                .map(|(group, bound)| (group.path().to_path_buf(), bound))
                .collect::<Vec<_>>(),
            vec![
                (
                    kernel.groups.join("user.slice/session.scope"),
                    8_589_934_592
                ),
                (kernel.groups.join("user.slice"), 17_179_869_184),
            ],
            "the nearest first"
        );
        laid(&kernel, "elsewhere", "max");
        assert_eq!(limit("/elsewhere").expect("read"), None, "no limit set");
        // The root of the process's control-group namespace: the mount.
        let root = placement(&kernel, "/").expect("read");
        assert_eq!((root.limit(), root.group), (None, kernel.groups.clone()));
        // This process's own list, read.
        let said = |list: &str| {
            std::fs::write(&kernel.cgroup, list).expect("written");
            placed(&kernel)
                .map(|placed| placed.limit())
                .map_err(|error| atomos_error::said(&error))
        };
        assert_eq!(
            said("0::/user.slice/session.scope\n"),
            Ok(Some(8_589_934_592))
        );
        assert_eq!(
            said("1:name=systemd:/\n"),
            Err(format!(
                "{} names no group of the unified hierarchy: it has no line `0::<path>`",
                kernel.cgroup.display()
            )),
            "no unified group is no bound"
        );
        std::fs::remove_file(kernel.groups.join("user.slice/memory.max")).expect("removed");
        let unread = said("0::/user.slice/session.scope\n");
        assert!(
            unread.as_ref().is_err_and(|said| said.starts_with(&format!(
                "{} could not be read: ",
                kernel.groups.join("user.slice/memory.max").display()
            ))),
            "{unread:?}"
        );
        assert_eq!(
            said("0::/../x\n"),
            Err(
                "`/../x` names no group beneath the hierarchy's mount: a part of it climbs (`..`) \
                 or names the current directory (`.`)"
                    .to_owned()
            ),
            "a group outside the namespace"
        );
    }

    #[test]
    fn the_key_is_the_host_name_and_never_a_path() {
        assert_eq!(key("atomos-build5\n").as_deref(), Some("atomos-build5"));
        assert_eq!(
            key("Builder.Example.Org").as_deref(),
            Some("builder.example.org")
        );
        assert_eq!(key(&"a".repeat(63)).map(|key| key.len()), Some(63));
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(key(&longest).map(|key| key.len()), Some(253));
        for wrong in [
            "",
            ".",
            "..",
            "a/b",
            "../up",
            "-lead",
            "trail-",
            "two..dots",
            "under_score",
            "space d",
            "\u{e9}t\u{e9}",
            &"a".repeat(64),
            &format!("{longest}x"),
        ] {
            assert_eq!(key(wrong), None, "{wrong:?}");
        }
    }

    /// Verifies: REQ-CI-353. Technique: fault injection (each file gone or
    /// saying nothing taken, in the order the machine is read). Oracle:
    /// specification: a machine is its kernel's memory, its group's bound
    /// where less, and its name; a file that cannot be read is said, and a
    /// bound unread never taken for none.
    #[test]
    fn a_machine_is_measured_by_its_kernel_s_files() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name);
        let kernel = kernel_in(directory.path());
        let measured =
            |told: &Told| measured_by(told, 8, &kernel).map_err(|error| atomos_error::said(&error));
        let path = at("meminfo").display().to_string();
        assert!(
            measured(&told(None, None)).is_err_and(|error| error.starts_with(&format!(
                "the machine's memory could not be read from {path}: "
            )))
        );
        std::fs::write(at("meminfo"), "MemTotal: many kB\n").expect("written");
        assert_eq!(
            measured(&told(None, None)),
            Err(format!(
                "{path} is not the kernel's account of the memory: line 1 is not a name, a \
                 colon and an amount as the kernel writes one"
            ))
        );
        std::fs::write(at("meminfo"), "MemFree: 1 kB\n").expect("written");
        assert_eq!(
            measured(&told(None, None)),
            Err(format!("{path} says no MemTotal"))
        );
        // 16 GiB, and no list of its groups: its bound is not known.
        std::fs::write(at("meminfo"), "MemTotal: 16777216 kB\n").expect("written");
        let cgroup = at("cgroup").display().to_string();
        assert!(
            measured(&told(None, None)).is_err_and(|error| error.starts_with(&format!(
                "the memory bounds of the run's control group could not be read: {cgroup} could \
                 not be read: "
            ))),
            "{:?}",
            measured(&told(None, None))
        );
        // A group whose bound cannot be read: not known either.
        std::fs::write(at("cgroup"), "0::/ci\n").expect("written");
        std::fs::create_dir_all(at("groups/ci")).expect("made");
        std::fs::write(at("groups/ci/cgroup.controllers"), "memory\n").expect("written");
        assert!(
            measured(&told(None, None)).is_err_and(|error| error.starts_with(&format!(
                "the memory bounds of the run's control group could not be read: {} could not be \
                 read: ",
                at("groups/ci/memory.max").display()
            ))),
            "{:?}",
            measured(&told(None, None))
        );
        // Unbounded, and no name: none to keep its times under.
        laid(&kernel, "ci", "max");
        let hostname = at("hostname").display().to_string();
        assert!(
            measured(&told(None, None)).is_err_and(|error| error.starts_with(&format!(
                "the machine's host name could not be read from {hostname}: "
            )))
        );
        std::fs::write(at("hostname"), "../elsewhere\n").expect("written");
        assert_eq!(
            measured(&told(None, None)),
            Err(format!(
                "{hostname} says \"../elsewhere\", which is no host name (RFC 1123) to keep the machine's times under"
            ))
        );
        // Its name keys it.
        std::fs::write(at("hostname"), "builder\n").expect("written");
        let machine = measured_by(&told(None, None), 8, &kernel).expect("measured");
        assert_eq!(
            (machine.cores, machine.memory, machine.key.as_str()),
            (8, 16 << 30, "builder")
        );
        // A group's limit bounds it.
        laid(&kernel, "ci", "8589934592");
        let machine = measured_by(&told(None, Some("4")), 8, &kernel).expect("measured");
        assert_eq!(
            (machine.cores, machine.memory, machine.key.as_str()),
            (4, 8 << 30, "builder")
        );
        assert!(measured(&told(Some("x"), None)).is_err());
    }

    #[test]
    fn what_the_environment_tells_is_read_from_it() {
        let told = Told::from_environment();
        let read = |name| {
            std::env::var(name)
                .ok()
                .filter(|value: &String| !value.is_empty())
        };
        assert_eq!(told.cores, read("ATOMOS_CI_CORES"));
        assert_eq!(told.cargo_jobs, read("CARGO_BUILD_JOBS"));
    }

    #[test]
    fn this_machine_is_measured() {
        let machine = measured(&told(Some("3"), None)).expect("measured");
        assert_eq!(machine.cores, 3);
        assert!(machine.memory > 0);
        let name = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("named");
        assert_eq!(Some(machine.key), key(&name));
    }
}
