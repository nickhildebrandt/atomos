// SPDX-License-Identifier: Apache-2.0

//! The machine a run is on: the cores and the memory it may use, as the
//! kernel says them -- the processors this process may run on and the
//! limits of its control group included -- and the key its times are kept
//! under. Nothing here assumes a machine: the same run fits a laptop of 8
//! cores and a build VM of 64, only slower (the owner, 2026-12-20).

use std::path::{Path, PathBuf};

use atomos_syscall_process::control_group::{self, Group};
use atomos_syscall_process::meminfo::Meminfo;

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

/// What the kernel holds of the memory its account says, in bytes: the
/// whole (`MemTotal`) less what is free (`MemFree`) and what holds pages
/// of files and of processes -- the buffers, the page cache with shared
/// memory, the swap cache and the processes' anonymous pages (`Buffers`,
/// `Cached`, `SwapCached`, `AnonPages`), and the pool of huge pages laid
/// aside (`Hugetlb`, where the kernel says it: since Linux 4.16), which is
/// no kernel's own: it is the guests' where they are backed by it, as
/// roadmap M0.207 weighs (no guest is today, and a pool no guest uses is
/// then room that no guest can take). What is left is the kernel's own --
/// its slab caches, the reclaimable ones among them, its stacks, page
/// tables, per-processor and vmalloc areas -- and what drivers took from
/// the page allocator directly, which no field of its own names (5 to 9
/// GiB on the build VMs, read on 2026-12-28): counted whole, never
/// assembled from the fields that name a part. The account is
/// `/proc/meminfo` as its one parser reads it
/// (`atomos_syscall_process::meminfo`). None where a field other than
/// `Hugetlb` is missing.
#[must_use]
pub fn kernel_memory(account: &Meminfo) -> Option<u64> {
    let field = |name| account.bytes(name);
    let held = [
        field("MemFree")?,
        field("Buffers")?,
        field("Cached")?,
        field("SwapCached")?,
        field("AnonPages")?,
        field("Hugetlb").unwrap_or(0),
    ]
    .into_iter()
    .fold(0_u64, u64::saturating_add);
    Some(account.total()?.saturating_sub(held))
}

/// The pages the kernel keeps free for itself, as `/proc/zoneinfo`'s text
/// says each zone's: the zone's high watermark and the largest of its
/// reserves for allocations that could have used a higher zone (its
/// `protection`), no more than the pages it manages -- the kernel's own
/// sum, `calculate_totalreserve_pages` in `mm/page_alloc.c`, which
/// `MemAvailable` keeps back as well. A zone whose watermark, reserves or
/// managed pages it does not say makes it none: the text is no zoneinfo.
#[must_use]
pub fn reserved_pages(zoneinfo: &str) -> Option<u64> {
    /// A zone as read so far: its high watermark, largest reserve and
    /// managed pages.
    #[derive(Default)]
    struct Zone {
        high: Option<u64>,
        protection: Option<u64>,
        managed: Option<u64>,
    }
    fn kept(zone: &Zone) -> Option<u64> {
        Some(
            zone.high?
                .saturating_add(zone.protection?)
                .min(zone.managed?),
        )
    }
    let mut zones = Vec::new();
    let mut zone: Option<Zone> = None;
    for line in zoneinfo.lines() {
        if line.starts_with("Node ") {
            zones.extend(zone.replace(Zone::default()));
            continue;
        }
        let Some(current) = zone.as_mut() else {
            continue;
        };
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            // The watermark's line, never a processor's page set's `high:`.
            ["high", pages] => current.high = Some(pages.parse().ok()?),
            ["managed", pages] => current.managed = Some(pages.parse().ok()?),
            ["protection:", ..] => {
                let listed = line
                    .split_once(':')?
                    .1
                    .trim()
                    .strip_prefix('(')?
                    .strip_suffix(')')?;
                let mut most = 0_u64;
                for pages in listed.split(',') {
                    most = most.max(pages.trim().parse().ok()?);
                }
                current.protection = Some(most);
            }
            _ => {}
        }
    }
    zones.extend(zone);
    if zones.is_empty() {
        return None;
    }
    zones
        .iter()
        .map(kept)
        .try_fold(0_u64, |sum, kept| Some(sum.saturating_add(kept?)))
}

/// How the kernel bounds the data waiting to be written back to the
/// disks, as `/proc/sys/vm` says it: `dirty_bytes` where it is set, a
/// share of the memory that may hold such data, `dirty_ratio`, where it is
/// not (`proc_sys_vm(5)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writeback {
    /// At most so many bytes (`vm.dirty_bytes`).
    Bytes(u64),
    /// At most so many hundredths of the free memory and the page cache
    /// (`vm.dirty_ratio`, `dirty_bytes` nought).
    Ratio(u64),
}

impl Writeback {
    /// The setting `dirty_bytes` and `dirty_ratio`, the texts of the two
    /// files, say: none where either is no number.
    #[must_use]
    pub fn of(dirty_bytes: &str, dirty_ratio: &str) -> Option<Self> {
        let bytes: u64 = dirty_bytes.trim().parse().ok()?;
        let ratio: u64 = dirty_ratio.trim().parse().ok()?;
        Some(if bytes == 0 {
            Self::Ratio(ratio)
        } else {
            Self::Bytes(bytes)
        })
    }

    /// The most data that may wait to be written, in bytes, where the
    /// memory outside the guests that may hold it -- the free memory and
    /// the page cache (`global_dirtyable_memory`) -- is `files` bytes
    /// beside it: `dirty_bytes` whole; under a ratio `r`, the share `r` of
    /// `files` and of itself, `files * r / (100 - r)`, since the data
    /// waiting is page cache too. All of it where every page may wait
    /// (`r` 100).
    #[must_use]
    pub fn ceiling(self, files: u64) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Ratio(ratio) if ratio >= 100 => u64::MAX,
            Self::Ratio(ratio) => {
                let ceiling = u128::from(files) * u128::from(ratio) / u128::from(100 - ratio);
                u64::try_from(ceiling).unwrap_or(u64::MAX)
            }
        }
    }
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
    /// `/proc/zoneinfo`, the memory's zones and what the kernel keeps free
    /// in each.
    pub zoneinfo: PathBuf,
    /// `/proc/sys/vm`, the kernel's settings of its memory.
    pub settings: PathBuf,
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
            zoneinfo: PathBuf::from("/proc/zoneinfo"),
            settings: PathBuf::from("/proc/sys/vm"),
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
    use super::{
        Kernel, Told, Writeback, cores, kernel_memory, key, measured, measured_by, placed,
        placement, reserved_pages,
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
            zoneinfo: at.join("zoneinfo"),
            settings: at.join("settings"),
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

    /// Verifies: REQ-CI-641. Technique: scenario (atomos-build24's
    /// `/proc/meminfo` of 2026-12-28, idle) and partition (each field the
    /// figure needs missing; the fields saying more than the whole; a pool
    /// of huge pages laid aside, and a kernel that says none). Oracle:
    /// specification: proc(5) -- what is neither free nor a page of a
    /// file, a process or the pool of huge pages is the kernel's, read
    /// from the account the file's one parser gives.
    #[test]
    fn the_kernel_holds_what_is_neither_free_nor_a_page_of_a_file_or_a_process() {
        let fields = [
            "MemTotal:       263914180 kB",
            "MemFree:        186798120 kB",
            "MemAvailable:   251023556 kB",
            "Buffers:           11696 kB",
            "Cached:         55997180 kB",
            "SwapCached:            0 kB",
            "AnonPages:        824844 kB",
            "Slab:           14686240 kB",
        ];
        // Each account read by the file's one parser, as the run reads it.
        let share = |text: &str| {
            kernel_memory(
                &atomos_syscall_process::meminfo::read(text.as_bytes())
                    .expect("the kernel's own lines"),
            )
        };
        let meminfo = fields.join("\n");
        assert_eq!(
            share(&meminfo),
            Some((263_914_180 - 186_798_120 - 11_696 - 55_997_180 - 824_844) * 1024),
            "19.3 GiB, of which the slab caches name 14.0"
        );
        for missing in [0, 1, 3, 4, 5, 6] {
            let without: Vec<&str> = fields
                .iter()
                .enumerate()
                .filter(|(at, _)| *at != missing)
                .map(|(_, field)| *field)
                .collect();
            assert_eq!(share(&without.join("\n")), None, "{}", fields[missing]);
        }
        assert_eq!(
            share(
                "MemTotal: 4 kB\nMemFree: 4 kB\nBuffers: 0 kB\nCached: 4 kB\nSwapCached: 0 kB\n\
                 AnonPages: 0 kB\n"
            ),
            Some(0),
            "fields read at different instants that say more than the whole say nought"
        );
        // A pool of 64 GiB of huge pages laid aside for guests (M0.207
        // weighs one) is the guests', not the kernel's, and leaves the
        // kernel's share as it was; a kernel before 4.16, which says no
        // `Hugetlb`, has none.
        let pooled = format!(
            "{}\nHugetlb:        67108864 kB",
            fields
                .iter()
                .map(|field| match field.split_once(':') {
                    Some(("MemFree", _)) => "MemFree:        119689256 kB".to_owned(),
                    _ => (*field).to_owned(),
                })
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert_eq!(share(&pooled), share(&meminfo));
        assert!(
            !meminfo.contains("Hugetlb:"),
            "the scenario above is the kernel that says no pool"
        );
    }

    /// Verifies: REQ-CI-641. Technique: scenario (this workstation's
    /// `/proc/zoneinfo` of 2026-12-28, a processor's page set's `high:`
    /// among it) and error guessing (a zone that does not say its
    /// watermark, protection or managed pages; a count that is no number;
    /// no zone). Oracle: specification: `mm/page_alloc.c`,
    /// `calculate_totalreserve_pages` -- each zone's high watermark and
    /// largest protection, no more than its managed pages.
    #[test]
    fn the_pages_kept_free_are_each_zone_s_high_watermark_and_largest_protection() {
        let zoneinfo = "Node 0, zone      DMA\n  per-node stats\n      nr_inactive_anon 1\n  \
                        pages free     3840\n        boost    0\n        min      6\n        \
                        low      8\n        high     10\n        managed  3840\n        \
                        protection: (0, 1420, 61696, 61696, 61696)\n  pagesets\n    cpu: 0\n              \
                        count: 0\n              high:  5\n\
                        Node 0, zone    DMA32\n        high     1160\n        managed  420242\n        \
                        protection: (0, 0, 60275, 60275, 60275)\n\
                        Node 0, zone   Normal\n        high     48883\n        managed  15432243\n        \
                        protection: (0, 0, 0, 0, 0)\n\
                        Node 0, zone  Movable\n        high     32\n        managed  0\n        \
                        protection: (0, 0, 0, 0, 0)\n";
        // DMA: 10 + 61696, no more than its 3840; DMA32: 1160 + 60275;
        // Normal: 48883; Movable: none managed.
        assert_eq!(
            reserved_pages(zoneinfo),
            Some(3840 + 1160 + 60_275 + 48_883)
        );
        assert_eq!(reserved_pages(""), None, "no zone");
        for wrong in [
            "Node 0, zone Normal\n        managed  10\n        protection: (0)\n",
            "Node 0, zone Normal\n        high     1\n        protection: (0)\n",
            "Node 0, zone Normal\n        high     1\n        managed  10\n",
            "Node 0, zone Normal\n        high     many\n        managed  10\n        protection: (0)\n",
            "Node 0, zone Normal\n        high     1\n        managed  -1\n        protection: (0)\n",
            "Node 0, zone Normal\n        high     1\n        managed  10\n        protection: (0, x)\n",
            "Node 0, zone Normal\n        high     1\n        managed  10\n        protection: 0, 1\n",
            "Node 0, zone Normal\n        high     1\n        managed  10\n        protection: (0, 1\n",
        ] {
            assert_eq!(reserved_pages(wrong), None, "{wrong}");
        }
        assert_eq!(
            reserved_pages(
                "        high     7\nNode 0, zone Normal\n        high     1\n        managed  10\n        \
                 protection: (0, 2)\n"
            ),
            Some(3),
            "what stands before the first zone is no zone's"
        );
    }

    /// Verifies: REQ-CI-641. Technique: partition (`dirty_bytes` set or
    /// nought; a ratio of a fifth, of all, of none; a file that is no
    /// number). Oracle: specification: `proc_sys_vm(5)` -- `dirty_bytes`
    /// set makes `dirty_ratio` count for nothing; the ratio's ceiling is
    /// its share of what may hold the data, the data itself among it.
    #[test]
    fn the_data_waiting_to_be_written_is_bounded_by_its_bytes_or_by_a_share() {
        assert_eq!(
            Writeback::of("4294967296\n", "20\n"),
            Some(Writeback::Bytes(1 << 32))
        );
        assert_eq!(Writeback::of("0\n", "20\n"), Some(Writeback::Ratio(20)));
        assert_eq!(Writeback::of("0\n", "a fifth\n"), None);
        assert_eq!(Writeback::of("-1\n", "20\n"), None);
        assert_eq!(Writeback::Bytes(1 << 32).ceiling(20 << 30), 1 << 32);
        assert_eq!(Writeback::Ratio(20).ceiling(20 << 30), 5 << 30);
        assert_eq!(
            Writeback::Ratio(20).ceiling(u64::MAX),
            u64::MAX / 4,
            "no overflow on the way"
        );
        assert_eq!(Writeback::Ratio(0).ceiling(20 << 30), 0);
        assert_eq!(Writeback::Ratio(100).ceiling(0), u64::MAX, "every page");
        assert_eq!(Writeback::Ratio(250).ceiling(0), u64::MAX, "every page");
    }

    #[test]
    fn the_key_is_the_host_name_and_never_a_path() {
        assert_eq!(key("atomos-build5\n").as_deref(), Some("atomos-build5"));
        assert_eq!(
            key("Builder.Example.Org").as_deref(),
            Some("builder.example.org")
        );
        assert_eq!(key(&"a".repeat(63)).map(|key| key.len()), Some(63));
        // A kernel's host name is often one label, and may be a number.
        assert_eq!(key("1234").as_deref(), Some("1234"));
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
