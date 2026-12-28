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
    let listed = atomos_syscall_process::control_group::listed_group(cgroup)?;
    atomos_syscall_process::control_group::bounded(root, listed)
        .into_iter()
        .map(|(group, bound)| (group.path().to_path_buf(), bound))
        .reduce(|tightest, group| {
            if group.1 < tightest.1 {
                group
            } else {
                tightest
            }
        })
}

/// The memory `/proc/meminfo`'s text says is available, in bytes: what the
/// kernel can give a program without swapping (`MemAvailable`), its own
/// reserves already kept back.
#[must_use]
pub fn available_memory(meminfo: &str) -> Option<u64> {
    meminfo_field(meminfo, "MemAvailable:")
}

/// What the kernel holds of the memory `/proc/meminfo`'s text says, in
/// bytes: the whole (`MemTotal`) less what is free (`MemFree`) and what
/// holds pages of files and of processes -- the buffers, the page cache
/// with shared memory, the swap cache and the processes' anonymous pages
/// (`Buffers`, `Cached`, `SwapCached`, `AnonPages`), and the pool of huge
/// pages laid aside (`Hugetlb`, where the kernel says it: since Linux
/// 4.16), which is no kernel's own: it is the guests' where they are backed
/// by it, as roadmap M0.207 weighs (no guest is today, and a pool no guest
/// uses is then room that no guest can take). What is
/// left is the kernel's own -- its slab caches, the reclaimable ones among
/// them, its stacks, page tables, per-processor and vmalloc areas -- and
/// what drivers took from the page allocator directly, which no field of
/// its own names (5 to 9 GiB on the build VMs, read on 2026-12-28): counted
/// whole, never assembled from the fields that name a part. None where a
/// field other than `Hugetlb` is missing.
#[must_use]
pub fn kernel_memory(meminfo: &str) -> Option<u64> {
    let field = |name| meminfo_field(meminfo, name);
    let held = [
        field("MemFree:")?,
        field("Buffers:")?,
        field("Cached:")?,
        field("SwapCached:")?,
        field("AnonPages:")?,
        field("Hugetlb:").unwrap_or(0),
    ]
    .into_iter()
    .fold(0_u64, u64::saturating_add);
    Some(field("MemTotal:")?.saturating_sub(held))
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
        Kernel, Told, Writeback, available_memory, bounding_group, cores, group_limit,
        kernel_memory, key, measured, measured_by, reserved_pages, total_memory,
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

    /// Verifies: REQ-CI-641. Technique: scenario (atomos-build24's
    /// `/proc/meminfo` of 2026-12-28, idle) and partition (each field the
    /// figure needs missing; the fields saying more than the whole; a pool
    /// of huge pages laid aside, and a kernel that says none). Oracle:
    /// specification: proc(5) -- what is neither free nor a page of a
    /// file, a process or the pool of huge pages is the kernel's.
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
        let meminfo = fields.join("\n");
        assert_eq!(
            kernel_memory(&meminfo),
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
            assert_eq!(
                kernel_memory(&without.join("\n")),
                None,
                "{}",
                fields[missing]
            );
        }
        assert_eq!(
            kernel_memory(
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
        assert_eq!(kernel_memory(&pooled), kernel_memory(&meminfo));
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
            zoneinfo: at("zoneinfo"),
            settings: at("settings"),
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
