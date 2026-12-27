// SPDX-License-Identifier: Apache-2.0

//! The machine a run is on: the cores and the memory it may use, as the
//! kernel says them -- the processors this process may run on and the
//! limits of its control group included -- and the key its times are kept
//! under. Nothing here assumes a machine: the same run fits a laptop of 8
//! cores and a build VM of 64, only slower (the owner, 2026-12-20).

use std::path::{Path, PathBuf};

/// What a run may use of the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// The kernel's account of the memory says no total.
    #[error("{path} says no MemTotal")]
    NoTotal {
        /// The file.
        path: String,
    },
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

/// The total memory `/proc/meminfo`'s text says, in bytes.
#[must_use]
pub fn total_memory(meminfo: &str) -> Option<u64> {
    meminfo_field(meminfo, "MemTotal:")
}

/// The tightest memory limit of the control group `cgroup` -- the path
/// `/proc/self/cgroup`'s line `0::` names -- and of those above it, as the
/// files `memory.max` under `root` say them; none where none is set. A
/// path that climbs (`..`) or names the current directory (`.`) is no
/// control group's: the kernel writes neither, and the files read stay
/// under `root`.
#[must_use]
pub fn group_limit(root: &Path, cgroup: &str) -> Option<u64> {
    bounding_group(root, cgroup).map(|(_, limit)| limit)
}

/// The control group whose `memory.max` is the tightest of `cgroup`'s and
/// those above it, as [`group_limit`] reads them, and that limit: the group
/// whose bound the kernel holds `cgroup`'s processes to first. The nearest
/// of several equal ones; none where none is set.
#[must_use]
pub fn bounding_group(root: &Path, cgroup: &str) -> Option<(PathBuf, u64)> {
    bounded_groups(root, cgroup)
        .into_iter()
        .reduce(|tightest, group| {
            if group.1 < tightest.1 {
                group
            } else {
                tightest
            }
        })
}

/// Every control group of `cgroup`'s and those above it whose
/// `memory.max` is a figure, as [`group_limit`] reads them, the nearest
/// first, each with its limit: every bound the kernel holds `cgroup`'s
/// processes to.
#[must_use]
pub fn bounded_groups(root: &Path, cgroup: &str) -> Vec<(PathBuf, u64)> {
    let Some(own) = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|own| own.trim_start_matches('/'))
    else {
        return Vec::new();
    };
    if own.split('/').any(|part| part == ".." || part == ".") {
        return Vec::new();
    }
    let mut group = root.join(own);
    let mut bounded = Vec::new();
    loop {
        if let Ok(text) = std::fs::read_to_string(group.join("memory.max"))
            && let Ok(limit) = text.trim().parse::<u64>()
        {
            bounded.push((group.clone(), limit));
        }
        if group == root || !group.pop() || !group.starts_with(root) {
            return bounded;
        }
    }
}

/// The memory `/proc/meminfo`'s text says is available, in bytes: what the
/// kernel can give a program without swapping (`MemAvailable`), its own
/// reserves already kept back.
#[must_use]
pub fn available_memory(meminfo: &str) -> Option<u64> {
    meminfo_field(meminfo, "MemAvailable:")
}

/// A field of `/proc/meminfo`'s text in kibibytes, `name` with its colon, in
/// bytes.
fn meminfo_field(meminfo: &str, name: &str) -> Option<u64> {
    meminfo.lines().find_map(|line| {
        let rest = line.strip_prefix(name)?;
        let kibibytes: u64 = rest.trim().strip_suffix("kB")?.trim().parse().ok()?;
        kibibytes.checked_mul(1024)
    })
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
/// A count told that is no number, or a kernel whose memory cannot be read.
pub fn measured(told: &Told) -> Result<Machine, Error> {
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    measured_by(told, available, &Kernel::this())
}

/// The machine `kernel`'s files say, `available` cores to this process,
/// as `told` amends it.
///
/// # Errors
///
/// A count told that is no number, or memory the files do not say.
pub fn measured_by(told: &Told, available: usize, kernel: &Kernel) -> Result<Machine, Error> {
    let meminfo = kernel.meminfo.display().to_string();
    let text = std::fs::read_to_string(&kernel.meminfo).map_err(|source| Error::Memory {
        path: meminfo.clone(),
        source,
    })?;
    let total = total_memory(&text).ok_or(Error::NoTotal { path: meminfo })?;
    let cgroup = std::fs::read_to_string(&kernel.cgroup).unwrap_or_default();
    let memory = group_limit(&kernel.groups, &cgroup).map_or(total, |limit| limit.min(total));
    let path = kernel.hostname.display().to_string();
    let name = std::fs::read_to_string(&kernel.hostname).map_err(|source| Error::Hostname {
        path: path.clone(),
        source,
    })?;
    let key = key(&name).ok_or_else(|| Error::NoHostname {
        path,
        name: name.trim_end_matches('\n').to_owned(),
    })?;
    Ok(Machine {
        cores: cores(told, available)?,
        memory,
        key,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Kernel, Told, available_memory, bounding_group, cores, group_limit, key, measured,
        measured_by, total_memory,
    };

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

    #[test]
    fn the_memory_is_the_kernel_s_total() {
        let meminfo = "MemFree:  100 kB\nMemTotal:       131072 kB\nMemAvailable: 5 kB\n";
        assert_eq!(total_memory(meminfo), Some(131_072 * 1024));
        assert_eq!(total_memory("MemFree: 1 kB\n"), None);
        assert_eq!(total_memory("MemTotal: many kB\n"), None);
        assert_eq!(total_memory("MemTotal: 12 MB\n"), None);
    }

    #[test]
    fn the_tightest_limit_of_the_group_and_those_above_it_holds() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let leaf = root.path().join("user.slice/session.scope");
        std::fs::create_dir_all(&leaf).expect("made");
        std::fs::write(root.path().join("user.slice/memory.max"), "17179869184\n")
            .expect("written");
        std::fs::write(leaf.join("memory.max"), "max\n").expect("written");
        let cgroup = "0::/user.slice/session.scope\n";
        assert_eq!(group_limit(root.path(), cgroup), Some(17_179_869_184));
        std::fs::write(leaf.join("memory.max"), "8589934592\n").expect("written");
        assert_eq!(group_limit(root.path(), cgroup), Some(8_589_934_592));
        assert_eq!(
            group_limit(root.path(), "1:name=systemd:/\n"),
            None,
            "no unified group"
        );
        assert_eq!(
            group_limit(root.path(), "0::/elsewhere\n"),
            None,
            "no limit set"
        );
        // A path that climbs out of the root reads nothing outside it: the
        // limit beside the root is no group's of it.
        let inner = root.path().join("inner");
        std::fs::create_dir_all(&inner).expect("made");
        std::fs::write(root.path().join("memory.max"), "4096\n").expect("written");
        assert_eq!(group_limit(&inner, "0::/../x\n"), None, "climbs");
        assert_eq!(
            group_limit(&inner, "0::/./x\n"),
            None,
            "names the directory"
        );
        assert_eq!(group_limit(&inner, "0::/x\n"), None, "stays under it");
    }

    /// Verifies: REQ-CI-641. Technique: boundary (a bound above, below and
    /// equal to another). Oracle: specification: the group the kernel holds
    /// the run to first is the one of the tightest bound, the nearest of two
    /// equal ones.
    #[test]
    fn the_bounding_group_is_the_one_of_the_tightest_limit_and_the_nearest_of_equals() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let slice = root.path().join("gate.slice");
        let scope = slice.join("run.scope");
        std::fs::create_dir_all(&scope).expect("made");
        std::fs::write(slice.join("memory.max"), "1024\n").expect("written");
        std::fs::write(scope.join("memory.max"), "max\n").expect("written");
        let cgroup = "0::/gate.slice/run.scope\n";
        assert_eq!(
            bounding_group(root.path(), cgroup),
            Some((slice.clone(), 1024)),
            "the slice bounds the scope below it"
        );
        std::fs::write(scope.join("memory.max"), "1024\n").expect("written");
        assert_eq!(
            bounding_group(root.path(), cgroup),
            Some((scope.clone(), 1024)),
            "of two equal, the nearest"
        );
        std::fs::write(scope.join("memory.max"), "512\n").expect("written");
        assert_eq!(bounding_group(root.path(), cgroup), Some((scope, 512)));
        assert_eq!(bounding_group(root.path(), "0::/elsewhere\n"), None);
    }

    /// Verifies: REQ-CI-641. Technique: partition (the field there, absent,
    /// not in kibibytes). Oracle: specification: proc(5), `MemAvailable`.
    #[test]
    fn the_available_memory_is_the_kernel_s_estimate() {
        let meminfo = "MemTotal: 131072 kB\nMemAvailable:    65536 kB\n";
        assert_eq!(available_memory(meminfo), Some(65_536 * 1024));
        assert_eq!(available_memory("MemTotal: 1 kB\n"), None);
        assert_eq!(available_memory("MemAvailable: 1 MB\n"), None);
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

    #[test]
    fn a_machine_is_measured_by_its_kernel_s_files() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name);
        let kernel = Kernel {
            meminfo: at("meminfo"),
            cgroup: at("cgroup"),
            groups: at("groups"),
            hostname: at("hostname"),
            processes: at("processes"),
        };
        let measured =
            |told: &Told| measured_by(told, 8, &kernel).map_err(|error| atomos_error::said(&error));
        let path = at("meminfo").display().to_string();
        assert!(
            measured(&told(None, None)).is_err_and(|error| error.starts_with(&format!(
                "the machine's memory could not be read from {path}: "
            )))
        );
        std::fs::write(at("meminfo"), "MemFree: 1 kB\n").expect("written");
        assert_eq!(
            measured(&told(None, None)),
            Err(format!("{path} says no MemTotal"))
        );
        // 16 GiB, and no name: none to keep its times under.
        std::fs::write(at("meminfo"), "MemTotal: 16777216 kB\n").expect("written");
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
        std::fs::write(at("cgroup"), "0::/ci\n").expect("written");
        std::fs::create_dir_all(at("groups/ci")).expect("made");
        std::fs::write(at("groups/ci/memory.max"), "8589934592\n").expect("written");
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
