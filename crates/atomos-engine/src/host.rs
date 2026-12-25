// SPDX-License-Identifier: Apache-2.0

//! What a machine needs to build images and to test them: the one table of
//! requirements (Q-318, M15.54, build-host B3) that the build's start, `atomos
//! test` and `atomos doctor`'s build and test roles run, and that
//! `docs/building.md`'s last section is generated from ([`page`]).
//!
//! Each row is an id, what it checks, when it runs, what failing it does --
//! refuse, warn or inform -- and what to do. Each is judged by [`judged`],
//! a function of what the machine was found to be ([`Found`]), never of the
//! machine itself: the callers gather what their rows need, the same way
//! for each ([`at_the_build_start`]), so the doctor cannot say yes where the build
//! says no (build-host §5).
//!
//! The image's requirements of a **target** -- memory, processors, disks,
//! TPM, the floor every device is held to -- are a table of their own,
//! derived per image and signed into its manifest
//! ([`atomos_config::requirements`], decision 0099), which the doctor's
//! target role holds a machine to. The two are kept apart: this one is what
//! the machine atomos runs on needs, that one what a machine atomos builds
//! for does.

use std::path::Path;

use crate::sandbox::{Failed, Probed, Step};

/// What a machine is held to as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// A machine atomos builds images on.
    Build,
    /// A machine `atomos test` starts machines on.
    Test,
}

/// When a row is judged, besides by `atomos doctor`, which judges every one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Runs {
    /// At the start of every build.
    BuildStart,
    /// At the start of a build that installs packages, before its first
    /// package step: the sandbox's check stage.
    PackageSteps,
    /// At the start of `atomos test`, before a machine is started.
    TestStart,
    /// By `atomos doctor` alone.
    Doctor,
}

impl Runs {
    /// As the documentation says it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::BuildStart => "at every build's start",
            Self::PackageSteps => "before a build's first package step",
            Self::TestStart => "at `atomos test`'s start",
            Self::Doctor => "by `atomos doctor` alone",
        }
    }
}

/// What failing a row does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Failing {
    /// What it runs for is refused, and `atomos doctor` exits 4 (M3.42).
    Refuses,
    /// Said as a warning; nothing is refused, and the doctor's exit code
    /// is not changed.
    Warns,
    /// Said as what the machine does instead: package steps only from the
    /// cache.
    Informs,
}

impl Failing {
    /// As the documentation says it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Refuses => "refuses",
            Self::Warns => "warns",
            Self::Informs => "informs",
        }
    }
}

/// How a row is judged: one function of [`Found`] each, in [`judged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The sandbox set up once, every step ([`crate::sandbox::Sandbox::probe`]).
    Sandbox,
    /// The sandbox's ids mapped, as `newuidmap` says.
    SubordinateIds,
    /// Room on the cache's file system.
    Space,
    /// Memory for a build.
    Memory,
    /// The clock synchronised.
    Clock,
    /// A trust store to check the archive's and the sources' servers by.
    TrustStore,
    /// The archive reached, through the proxy where one is named.
    Network,
    /// The processor's baseline, x86-64-v3 (decision 0301).
    Processor,
    /// KVM opened for reading and writing.
    Kvm,
    /// QEMU, its firmware and `swtpm` installed.
    Firmware,
    /// A row another roadmap row builds: its id kept, judged by nothing yet.
    Reserved {
        /// The roadmap row that builds it.
        row: &'static str,
    },
}

/// A requirement of the machine atomos runs on.
#[derive(Debug, Clone, Copy)]
pub struct Requirement {
    /// Its id, as `--json`, the documentation and every message say it.
    pub id: &'static str,
    /// What the machine is held to as.
    pub role: Role,
    /// What it holds the machine to, as the documentation says it.
    pub holds: &'static str,
    /// When it runs.
    pub runs: Runs,
    /// What failing it does.
    pub failing: Failing,
    /// What to do where it fails.
    pub remedy: &'static str,
    /// How it is judged.
    pub check: Check,
}

/// The room a first build of a project takes in the cache: about 10 GB,
/// as the manual's first image says (manual, "first-image").
pub const FIRST_BUILD: u64 = 10_000_000_000;

/// The room below which a build is refused: what a single package step's
/// tree and its archives take at most of the representative images'.
pub const LEAST_SPACE: u64 = 2 << 30;

/// The memory a cold build of the office gateway peaked at, with atomos's
/// allocator: 1,198 MB (measurement 0017, jemalloc as configured).
pub const BUILD_MEMORY: u64 = 1_198_000_000;

/// Every requirement, in the order the doctor says them.
pub const REQUIREMENTS: [Requirement; 13] = [
    Requirement {
        id: "build.not-root",
        role: Role::Build,
        holds: "the build runs as an ordinary user: the sandbox's root would be this machine's",
        runs: Runs::BuildStart,
        failing: Failing::Refuses,
        remedy: "build as an ordinary user; `atomos install --image` writes as root what was \
                 built",
        check: Check::Reserved { row: "M15.55" },
    },
    Requirement {
        id: "build.sandbox",
        role: Role::Build,
        holds: "the build sandbox is set up once, every step of a run's in its order: the user \
                namespace, the mapping, the overlay with `user.` attributes and file \
                capabilities on the cache's file system, its own /sys, /dev and /proc, \
                pivot_root, the capabilities taken, AppArmor's profile -- and the cache's file \
                system keeps change times of 10 ms or finer; where it is not, a build finishes \
                from the cache, and its first package step not in the cache is refused",
        runs: Runs::PackageSteps,
        failing: Failing::Refuses,
        remedy: "do what the causes named say; where none is named, the step and the kernel's \
                 answer say what refused it, and docs/building.md's section 3 what the build \
                 machine needs",
        check: Check::Sandbox,
    },
    Requirement {
        id: "build.subordinate-ids",
        role: Role::Build,
        holds: "this user's subordinate ids are mapped by `newuidmap` and `newgidmap`, whose \
                verdict is the one that counts (decision 0055)",
        runs: Runs::PackageSteps,
        failing: Failing::Informs,
        remedy: "install `uidmap`, give the user a range of 65536 (`usermod --add-subuids \
                 100000-165535 --add-subgids 100000-165535 <user>`) and build from a process \
                 without no_new_privs; until then a package step runs only from the cache",
        check: Check::SubordinateIds,
    },
    Requirement {
        id: "build.space",
        role: Role::Build,
        holds: "the cache's file system has room for a first build: about 10 GB; below 2 GiB \
                nothing is built",
        runs: Runs::BuildStart,
        failing: Failing::Refuses,
        remedy: "free room on the cache's file system, or put the cache on another with \
                 --cache or XDG_CACHE_HOME",
        check: Check::Space,
    },
    Requirement {
        id: "build.memory",
        role: Role::Build,
        holds: "the memory available to the build -- the machine's, and its control group's \
                `memory.max` -- holds a cold build's peak, 1.2 GB (measurement 0017)",
        runs: Runs::BuildStart,
        failing: Failing::Warns,
        remedy: "give the build more memory, or its control group a higher `memory.max`",
        check: Check::Memory,
    },
    Requirement {
        id: "build.clock",
        role: Role::Build,
        holds: "the kernel holds its clock synchronised: a build's version and the archive's \
                signatures are judged by it",
        runs: Runs::BuildStart,
        failing: Failing::Warns,
        remedy: "run a time daemon -- chrony or systemd-timesyncd -- and let it synchronise \
                 the clock",
        check: Check::Clock,
    },
    Requirement {
        id: "build.trust-store",
        role: Role::Build,
        holds: "a store of trusted roots is readable, by which the archive's and the sources' \
                servers are checked; without one a build is refused at its first fetch over \
                HTTPS, by the fetch itself",
        runs: Runs::Doctor,
        failing: Failing::Refuses,
        remedy: "install `ca-certificates`, or name a store with SSL_CERT_FILE",
        check: Check::TrustStore,
    },
    Requirement {
        id: "build.network",
        role: Role::Build,
        holds: "the archive answers, through the proxy the environment names where it names \
                one -- a tunnel, never opened (Q-568)",
        runs: Runs::Doctor,
        failing: Failing::Warns,
        remedy: "let this machine reach the archive, or name the proxy it reaches it through \
                 with https_proxy and http_proxy",
        check: Check::Network,
    },
    Requirement {
        id: "build.threads",
        role: Role::Build,
        holds: "a build uses as many threads as its memory carries",
        runs: Runs::BuildStart,
        failing: Failing::Warns,
        remedy: "give the build more memory",
        check: Check::Reserved { row: "M15.55" },
    },
    Requirement {
        id: "build.vm-kvm",
        role: Role::Build,
        holds: "/dev/kvm opens, for the build's own throwaway machine",
        runs: Runs::BuildStart,
        failing: Failing::Refuses,
        remedy: "give the user KVM: the group kvm",
        check: Check::Reserved { row: "M15.43" },
    },
    Requirement {
        id: "host.cpu",
        role: Role::Build,
        holds: "the processor is x86-64-v3, the baseline everything atomos builds is compiled \
                for (decision 0301)",
        runs: Runs::Doctor,
        failing: Failing::Warns,
        remedy: "build on a processor of x86-64-v3 (2015 or later)",
        check: Check::Processor,
    },
    Requirement {
        id: "test.kvm",
        role: Role::Test,
        holds: "/dev/kvm opens for reading and writing: a test's machines run on this \
                processor",
        runs: Runs::TestStart,
        failing: Failing::Refuses,
        remedy: "put the user in the group kvm; on a virtual machine, its host has to pass \
                 virtualisation through (nested); or test on QEMU's own clock, \
                 ATOMOS_TEST_CLOCK=virtual",
        check: Check::Kvm,
    },
    Requirement {
        id: "test.firmware",
        role: Role::Test,
        holds: "QEMU, the OVMF firmware built for Secure Boot with its variables, and swtpm \
                with what manufactures its TPM are installed",
        runs: Runs::TestStart,
        failing: Failing::Refuses,
        remedy: "install the Debian packages named beside each file missing",
        check: Check::Firmware,
    },
];

/// The requirement of `id`.
#[must_use]
pub fn requirement(id: &str) -> Option<&'static Requirement> {
    REQUIREMENTS.iter().find(|requirement| requirement.id == id)
}

/// How KVM opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kvm {
    /// Why it did not open for reading and writing; none where it did.
    pub refused: Option<String>,
    /// Whether the processor says this machine is a virtual one.
    pub virtual_machine: bool,
    /// Whether the user is in the group kvm.
    pub in_the_group: bool,
}

/// The archive as it answered, or did not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    /// What was asked.
    pub address: String,
    /// The proxy it was asked through, without its credentials; none for
    /// directly.
    pub through: Option<String>,
    /// Why it did not answer; none where it did.
    pub refused: Option<String>,
}

/// What a machine was found to be, as much as its caller asked: each part
/// none where it was not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// The sandbox's probe.
    pub probed: Option<Probed>,
    /// The cache's directory and the room on its file system, in bytes.
    pub space: Option<(String, u64)>,
    /// The memory available to a build, in bytes.
    pub memory: Option<u64>,
    /// Whether the clock is synchronised.
    pub clock: Option<bool>,
    /// The trust store, or why there is none.
    pub trust_store: Option<Result<String, String>>,
    /// The archive asked.
    pub network: Option<Vec<Reached>>,
    /// Whether the processor is x86-64-v3.
    pub processor: Option<bool>,
    /// KVM.
    pub kvm: Option<Kvm>,
    /// Of QEMU's, its firmware's and swtpm's files, each missing with the
    /// Debian package that installs it.
    pub firmware: Option<Vec<(String, String)>>,
}

/// A row judged.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Outcome {
    /// It holds.
    Held {
        /// What was found.
        found: String,
    },
    /// It holds, short of what is recommended: said as a warning,
    /// whatever failing the row does.
    Tight {
        /// What was found.
        found: String,
    },
    /// It does not.
    Short {
        /// What was found, and why it is short.
        found: String,
    },
    /// Not asked of the machine by this caller.
    NotAsked,
    /// Not reached: the probe stopped at an earlier step, short of its own
    /// row.
    Unreached {
        /// The step, by its word.
        step: &'static str,
    },
    /// Built by another roadmap row; judged by nothing yet.
    Reserved {
        /// The row.
        row: &'static str,
    },
}

/// Bytes said in gigabytes, one decimal, rounded down: never more room
/// than there is.
fn gigabytes(bytes: u64) -> String {
    let tenths = bytes / 100_000_000;
    format!("{}.{} GB", tenths / 10, tenths % 10)
}

/// How `found` judges `requirement`.
#[must_use]
pub fn judged(requirement: &Requirement, found: &Found) -> Outcome {
    match requirement.check {
        Check::Reserved { row } => Outcome::Reserved { row },
        Check::Sandbox => found.probed.as_ref().map_or(Outcome::NotAsked, sandbox),
        Check::SubordinateIds => found.probed.as_ref().map_or(Outcome::NotAsked, ids),
        Check::Space => found
            .space
            .as_ref()
            .map_or(Outcome::NotAsked, |(at, free)| space(at, *free)),
        Check::Memory => found.memory.map_or(Outcome::NotAsked, |available| {
            let said = format!(
                "{} MB available, and a cold build peaks at {} MB",
                available / 1_000_000,
                BUILD_MEMORY / 1_000_000
            );
            if available >= BUILD_MEMORY {
                Outcome::Held { found: said }
            } else {
                Outcome::Short { found: said }
            }
        }),
        Check::Clock => found.clock.map_or(Outcome::NotAsked, |synchronised| {
            if synchronised {
                Outcome::Held {
                    found: "the clock is synchronised".to_owned(),
                }
            } else {
                Outcome::Short {
                    found: "the kernel says its clock is not synchronised (adjtimex(2): \
                            TIME_ERROR)"
                        .to_owned(),
                }
            }
        }),
        Check::TrustStore => match &found.trust_store {
            None => Outcome::NotAsked,
            Some(Ok(store)) => Outcome::Held {
                found: store.clone(),
            },
            Some(Err(why)) => Outcome::Short { found: why.clone() },
        },
        Check::Network => found
            .network
            .as_ref()
            .map_or(Outcome::NotAsked, |asked| network(asked)),
        Check::Processor => found.processor.map_or(Outcome::NotAsked, |level| {
            if level {
                Outcome::Held {
                    found: "x86-64-v3".to_owned(),
                }
            } else {
                Outcome::Short {
                    found: "the processor is below x86-64-v3".to_owned(),
                }
            }
        }),
        Check::Kvm => found.kvm.as_ref().map_or(Outcome::NotAsked, opened),
        Check::Firmware => found
            .firmware
            .as_ref()
            .map_or(Outcome::NotAsked, |missing| {
                if missing.is_empty() {
                    Outcome::Held {
                        found: "QEMU, OVMF and swtpm are installed".to_owned(),
                    }
                } else {
                    Outcome::Short {
                        found: missing
                            .iter()
                            .map(|(file, package)| {
                                format!("{file} is not there: Debian's {package} installs it")
                            })
                            .collect::<Vec<_>>()
                            .join("; "),
                    }
                }
            }),
    }
}

/// `build.sandbox` of what the probe found: short where a step other than
/// the ids' failed -- those are `build.subordinate-ids`' -- or the change
/// times are too coarse.
fn sandbox(probed: &Probed) -> Outcome {
    match &probed.failed {
        Some(failed) if !failed.step.of_the_ids() => Outcome::Short {
            found: failed.to_string(),
        },
        Some(failed) => Outcome::Unreached {
            step: failed.step.word(),
        },
        None => Outcome::Held {
            found: probed.granularity.map_or_else(
                || "every step of a run".to_owned(),
                |unit| format!("every step of a run; change times kept in {unit:?}"),
            ),
        },
    }
}

/// Where the probe failed, as `--json` says it beside the rows
/// `build.sandbox` and `build.subordinate-ids`: the step, the kernel's
/// answer and the causes known to give it, each by its id.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Refused {
    /// The step, by its word.
    pub step: &'static str,
    /// The kernel's answer by its name, where there was one.
    pub errno: Option<String>,
    /// The causes known to give it, by their ids, the likeliest first.
    pub causes: Vec<&'static str>,
}

/// Where the probe `found` holds failed, for the row `requirement` that its
/// step is short of: none for any other row, or where nothing failed.
#[must_use]
pub fn refused(requirement: &Requirement, found: &Found) -> Option<Refused> {
    let failed = found.probed.as_ref()?.failed.as_ref()?;
    let own = match requirement.check {
        Check::Sandbox => !failed.step.of_the_ids(),
        Check::SubordinateIds => failed.step.of_the_ids(),
        _ => false,
    };
    own.then(|| Refused {
        step: failed.step.word(),
        errno: failed.errno_name(),
        causes: failed
            .causes
            .iter()
            .map(crate::sandbox::Cause::id)
            .collect(),
    })
}

/// `build.subordinate-ids` of what the probe found.
fn ids(probed: &Probed) -> Outcome {
    match &probed.failed {
        Some(failed) if failed.step.of_the_ids() => Outcome::Short {
            found: failed.to_string(),
        },
        // Past the mapping: `newuidmap` mapped them.
        Some(Failed { step, .. }) if *step > Step::Mapping => Outcome::Held {
            found: "mapped by newuidmap and newgidmap".to_owned(),
        },
        Some(failed) => Outcome::Unreached {
            step: failed.step.word(),
        },
        None => Outcome::Held {
            found: "mapped by newuidmap and newgidmap".to_owned(),
        },
    }
}

/// `build.space` of the room `free` on the file system of the cache at
/// `at`.
fn space(at: &str, free: u64) -> Outcome {
    let said = format!(
        "the cache at {at} has {} free, and a first build of a project takes about {} GB",
        gigabytes(free),
        FIRST_BUILD / 1_000_000_000
    );
    if free >= FIRST_BUILD {
        Outcome::Held { found: said }
    } else if free >= LEAST_SPACE {
        Outcome::Tight { found: said }
    } else {
        Outcome::Short { found: said }
    }
}

/// `build.network` of the archive as it answered.
fn network(asked: &[Reached]) -> Outcome {
    let said: Vec<String> = asked
        .iter()
        .map(|reached| {
            let through = reached.through.as_ref().map_or_else(
                || " directly".to_owned(),
                |proxy| format!(" through {proxy}"),
            );
            match &reached.refused {
                None => format!("{}{through} answered", reached.address),
                Some(why) => format!("{}{through} did not answer: {why}", reached.address),
            }
        })
        .collect();
    let found = said.join("; ");
    if asked.iter().all(|reached| reached.refused.is_none()) {
        Outcome::Held { found }
    } else {
        Outcome::Short { found }
    }
}

/// `test.kvm` of how KVM opened.
fn opened(kvm: &Kvm) -> Outcome {
    let Some(refused) = &kvm.refused else {
        return Outcome::Held {
            found: "/dev/kvm opens for reading and writing".to_owned(),
        };
    };
    let mut found = format!("/dev/kvm cannot be opened ({refused})");
    if !kvm.in_the_group {
        found.push_str("; the user is not in the group kvm");
    }
    if kvm.virtual_machine {
        found.push_str(
            "; this machine is a virtual machine: its host has to pass virtualisation through \
             (nested)",
        );
    }
    Outcome::Short { found }
}

/// The rows of `role` judged by `found`, in the table's order.
#[must_use]
pub fn role(role: Role, found: &Found) -> Vec<(&'static Requirement, Outcome)> {
    REQUIREMENTS
        .iter()
        .filter(|requirement| requirement.role == role)
        .map(|requirement| (requirement, judged(requirement, found)))
        .collect()
}

/// A row that failed, as a message says it: its id, what was found and
/// what to do.
#[must_use]
pub fn said(requirement: &Requirement, found: &str) -> String {
    format!("{}: {found} -- {}", requirement.id, requirement.remedy)
}

/// What a probe found of the sandbox, as a build holds it against its first
/// step the cache does not hold that installs packages (decision 0055):
/// none where every step held; else the step that failed and why, with the
/// id of the row it is short of and what to do.
#[must_use]
pub fn sandbox_ready(probed: &Probed) -> Option<String> {
    let failed = probed.failed.as_ref()?;
    let row = requirement(failed.step.requirement())?;
    Some(format!("{}: {failed} -- {}", row.id, row.remedy))
}

/// What this machine is, for the rows of the build judged at every build's
/// start: the room on the file system of the cache at `cache`, the memory
/// available, and the clock.
#[must_use]
pub fn at_the_build_start(cache: &Path) -> Found {
    Found {
        space: free(cache).map(|free| (cache.display().to_string(), free)),
        memory: available_memory(Path::new("/")),
        clock: atomos_syscall::system::clock_synchronised().ok(),
        ..Found::default()
    }
}

/// A machine short of a requirement that refuses.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Short {
    /// What was found falls short of the requirement `id`.
    #[error("{id}: {found} -- {remedy}")]
    Of {
        /// The requirement's id.
        id: &'static str,
        /// What was found, and why it is short.
        found: String,
        /// What to do.
        remedy: &'static str,
    },
}

/// The rows judged at every build's start, of what `found` says: the
/// warnings to say, or the refusal.
///
/// # Errors
///
/// [`Short`]: the first row that refuses, said with its id.
pub fn build_start(found: &Found) -> Result<Vec<String>, Short> {
    let mut warnings = Vec::new();
    for requirement in REQUIREMENTS
        .iter()
        .filter(|requirement| requirement.runs == Runs::BuildStart)
    {
        let outcome = judged(requirement, found);
        match (outcome, requirement.failing) {
            (Outcome::Short { found }, Failing::Refuses) => {
                return Err(Short::Of {
                    id: requirement.id,
                    found,
                    remedy: requirement.remedy,
                });
            }
            (Outcome::Short { found } | Outcome::Tight { found }, _) => {
                warnings.push(said(requirement, &found));
            }
            _ => {}
        }
    }
    Ok(warnings)
}

/// The room on the file system `path` is on that an unprivileged user may
/// fill, in bytes (statvfs(3)'s `f_bavail`).
#[must_use]
pub fn free(path: &Path) -> Option<u64> {
    let room = atomos_syscall::fs::statvfs(path).ok()?;
    room.f_bavail.checked_mul(room.f_frsize)
}

/// The memory available to a build on the machine whose root is `root`:
/// what the kernel says is available (`MemAvailable`, proc(5)), or what
/// this process's control group may still take below its `memory.max`
/// (cgroups(7), version 2), whichever is less. None where the kernel says
/// nothing.
#[must_use]
pub fn available_memory(root: &Path) -> Option<u64> {
    let meminfo = std::fs::read_to_string(root.join("proc/meminfo")).ok()?;
    let machine = meminfo.lines().find_map(|line| {
        let kibibytes = line
            .strip_prefix("MemAvailable:")?
            .trim()
            .strip_suffix("kB")?
            .trim();
        kibibytes.parse::<u64>().ok()?.checked_mul(1024)
    })?;
    Some(group_room(root).map_or(machine, |room| room.min(machine)))
}

/// What this process's control group may still take below its own
/// `memory.max` and every one above it -- the kernel holds a group to each
/// of its ancestors' limits too: the least room of any, none for groups
/// without a limit, or not to be read.
fn group_room(root: &Path) -> Option<u64> {
    let read = |path: &Path| std::fs::read_to_string(path).ok();
    let groups = read(&root.join("proc/self/cgroup"))?;
    let group = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
    let hierarchy = root.join("sys/fs/cgroup");
    let directory = hierarchy.join(group.trim().trim_start_matches('/'));
    directory
        .ancestors()
        .take_while(|directory| directory.starts_with(&hierarchy))
        .filter_map(|directory| {
            let most: u64 = read(&directory.join("memory.max"))?.trim().parse().ok()?;
            let used: u64 = read(&directory.join("memory.current"))?
                .trim()
                .parse()
                .ok()?;
            Some(most.saturating_sub(used))
        })
        .min()
}

/// How KVM opens on the machine whose root is `root`: for reading and
/// writing, as QEMU opens it -- and where it does not, whether the
/// processor says this is a virtual machine (the `hypervisor` flag of
/// `/proc/cpuinfo`, CPUID's bit 31 of ECX) and whether this process is in
/// the group kvm, by `/etc/group` and `/proc/self/status`.
#[must_use]
pub fn kvm(root: &Path) -> Kvm {
    let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap_or_default();
    Kvm {
        refused: std::fs::File::options()
            .read(true)
            .write(true)
            .open(root.join("dev/kvm"))
            .err()
            .map(|error| atomos_error::said(&error)),
        virtual_machine: read("proc/cpuinfo")
            .lines()
            .filter_map(|line| line.strip_prefix("flags"))
            .any(|flags| flags.split_whitespace().any(|flag| flag == "hypervisor")),
        in_the_group: in_the_group(&read("etc/group"), &read("proc/self/status")),
    }
}

/// Whether the group kvm, as `/etc/group`'s text `groups` names it, is
/// among the groups `/proc/self/status`'s text `status` gives the process:
/// its supplementary ones, or its own.
fn in_the_group(groups: &str, status: &str) -> bool {
    let Some(kvm) = atomos_accounts::group::entries(groups)
        .find(|entry| entry.name == "kvm")
        .map(|entry| entry.gid)
    else {
        return false;
    };
    let field = |name: &'static str| {
        status
            .lines()
            .filter_map(move |line| line.strip_prefix(name))
    };
    field("Groups:")
        .flat_map(str::split_whitespace)
        .chain(field("Gid:").filter_map(|ids| ids.split_whitespace().next()))
        .any(|id| id.parse() == Ok(kvm))
}

/// The line `docs/building.md`'s generated part begins with.
pub const GENERATED: &str = "<!-- @generated by `cargo xtask generate build-host` from \
                             atomos_engine::host::REQUIREMENTS, from here to the end; never \
                             edited by hand. -->";

/// The page `text`, its part from [`GENERATED`] on written again from the
/// table, the rest as it is: what `cargo xtask generate build-host` writes
/// to `docs/building.md`. None for a page without the line.
#[must_use]
pub fn page(text: &str) -> Option<String> {
    let (written, _) = text.split_once(GENERATED)?;
    Some(format!("{written}{GENERATED}\n\n{}", documented()))
}

/// The table as the documentation says it, in Markdown: one place the
/// documentation and the checks both come from (Q-318).
#[must_use]
pub fn documented() -> String {
    use std::fmt::Write as _;
    let mut text = String::from(
        "## 7. What the machine needs\n\nWhat a machine needs to build images and to test \
         them, each requirement with its id: what it holds the machine to, when it is judged \
         besides by `atomos doctor --role build` or `--role test`, which judges every one, \
         and what failing it does. A requirement that **refuses** stops what it is judged for, \
         and makes the doctor exit 4; one that **warns** is said, and the doctor's exit code \
         is not changed; one that **informs** says what the build does instead. A row another \
         roadmap row builds keeps its id here, and is judged by nothing yet. The requirements \
         of a machine atomos builds *for* are the image's own: [the requirements](requirements.md).\n\n\
         | Id | Holds the machine to | Judged | Failing it | What to do |\n\
         | --- | --- | --- | --- | --- |\n",
    );
    for requirement in &REQUIREMENTS {
        let judged = match requirement.check {
            Check::Reserved { row } => format!("not yet: roadmap {row}"),
            _ => requirement.runs.said().to_owned(),
        };
        let _ = writeln!(
            text,
            "| `{}` | {} | {judged} | {} | {} |",
            requirement.id,
            requirement.holds,
            requirement.failing.said(),
            requirement.remedy
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::{
        BUILD_MEMORY, Check, FIRST_BUILD, Failing, Found, Kvm, LEAST_SPACE, Outcome, REQUIREMENTS,
        Reached, Refused, Role, Runs, available_memory, build_start, documented, judged, page,
        refused, requirement, role, sandbox_ready,
    };
    use crate::sandbox::{Failed, Probed, Step};

    fn failed_at(step: Step) -> Probed {
        Probed {
            failed: Some(Failed {
                step,
                errno: Some(1),
                said: "refused".to_owned(),
                causes: Vec::new(),
            }),
            granularity: Some(Duration::from_nanos(1)),
        }
    }

    /// Requirement: one table, each row an id, the check, when it runs,
    /// what failing it does and the remedy (Q-318, M15.54 B3). Technique:
    /// property over every row. Oracle: the research's row list (P3) with
    /// the later decisions' changes, and the rows other roadmap rows build
    /// reserved by their ids (M15.55: build.not-root, build.threads;
    /// M15.43: build.vm-kvm).
    #[test]
    fn every_requirement_has_an_id_of_its_own_a_role_and_what_to_do() {
        let ids: Vec<&str> = REQUIREMENTS.iter().map(|row| row.id).collect();
        assert_eq!(
            ids,
            [
                "build.not-root",
                "build.sandbox",
                "build.subordinate-ids",
                "build.space",
                "build.memory",
                "build.clock",
                "build.trust-store",
                "build.network",
                "build.threads",
                "build.vm-kvm",
                "host.cpu",
                "test.kvm",
                "test.firmware",
            ]
        );
        for row in &REQUIREMENTS {
            assert!(
                !row.holds.is_empty() && !row.remedy.is_empty(),
                "{}",
                row.id
            );
            assert_eq!(requirement(row.id).map(|found| found.id), Some(row.id));
            let prefix = match row.role {
                Role::Build => ["build.", "host."].as_slice(),
                Role::Test => ["test."].as_slice(),
            };
            assert!(
                prefix.iter().any(|prefix| row.id.starts_with(prefix)),
                "{}",
                row.id
            );
        }
        assert!(requirement("build.nothing").is_none());
        let reserved: Vec<(&str, &str)> = REQUIREMENTS
            .iter()
            .filter_map(|row| match row.check {
                Check::Reserved { row: carrier } => Some((row.id, carrier)),
                _ => None,
            })
            .collect();
        assert_eq!(
            reserved,
            [
                ("build.not-root", "M15.55"),
                ("build.threads", "M15.55"),
                ("build.vm-kvm", "M15.43")
            ]
        );
    }

    /// Requirement: the sandbox's rows are judged by the probe: a step of
    /// the ids is `build.subordinate-ids`', which leaves package steps to
    /// the cache; any other is `build.sandbox`'s, which refuses (B2, B3).
    /// Technique: state transition over every step the probe can fail at.
    /// Oracle: decision 0055 (a build finishes from the cache without the
    /// ids) and the research's row list.
    #[test]
    fn a_probe_that_failed_is_judged_by_the_row_its_step_belongs_to() {
        let sandbox = requirement("build.sandbox").expect("a row");
        let ids = requirement("build.subordinate-ids").expect("a row");
        for step in Step::ALL {
            let probed = failed_at(step);
            let found = Found {
                probed: Some(probed.clone()),
                ..Found::default()
            };
            let (as_sandbox, as_ids) = (judged(sandbox, &found), judged(ids, &found));
            if step.of_the_ids() {
                assert_eq!(
                    as_sandbox,
                    Outcome::Unreached { step: step.word() },
                    "{step}"
                );
                assert!(matches!(as_ids, Outcome::Short { .. }), "{step}");
                let instead = sandbox_ready(&probed).expect("said");
                assert!(
                    instead.starts_with(&format!("build.subordinate-ids: step `{step}` failed")),
                    "{instead}"
                );
            } else {
                assert!(matches!(as_sandbox, Outcome::Short { .. }), "{step}");
                let refused = sandbox_ready(&probed).expect("said");
                assert!(
                    refused.starts_with(&format!(
                        "build.sandbox: step `{step}` failed (EPERM): refused -- "
                    )),
                    "{refused}"
                );
                let expected = if step > Step::Mapping {
                    "mapped by newuidmap and newgidmap"
                } else {
                    ""
                };
                match as_ids {
                    Outcome::Held { found } => assert_eq!(found, expected, "{step}"),
                    Outcome::Unreached { step: at } => {
                        assert_eq!((expected, at), ("", step.word()), "{step}");
                    }
                    other => panic!("{step}: {other:?}"),
                }
            }
        }
        let held = Probed {
            failed: None,
            granularity: Some(Duration::from_nanos(1)),
        };
        assert_eq!(sandbox_ready(&held), None);
        let found = Found {
            probed: Some(held),
            ..Found::default()
        };
        assert_eq!(
            judged(sandbox, &found),
            Outcome::Held {
                found: "every step of a run; change times kept in 1ns".to_owned()
            }
        );
        assert!(matches!(judged(ids, &found), Outcome::Held { .. }));
        assert_eq!(judged(sandbox, &Found::default()), Outcome::NotAsked);
        // A granularity not measured is not said.
        let unmeasured = Found {
            probed: Some(Probed {
                failed: None,
                granularity: None,
            }),
            ..Found::default()
        };
        assert_eq!(
            judged(sandbox, &unmeasured),
            Outcome::Held {
                found: "every step of a run".to_owned()
            }
        );
    }

    /// Requirement: `--json` says the step, the kernel's answer and the
    /// causes by their ids beside the row the step is short of, and beside
    /// no other (M15.54 B2). Technique: partition -- a step of the ids, any
    /// other, nothing failed, another row; an answer without a name.
    /// Oracle: the step's and the causes' ids, errno(3).
    #[test]
    fn where_the_probe_failed_is_said_beside_the_row_its_step_is_short_of_alone() {
        let sandbox = requirement("build.sandbox").expect("a row");
        let ids = requirement("build.subordinate-ids").expect("a row");
        let space = requirement("build.space").expect("a row");
        let mut probed = failed_at(Step::Namespaces);
        if let Some(failed) = probed.failed.as_mut() {
            failed.causes = vec![
                crate::sandbox::Cause::Container,
                crate::sandbox::Cause::Seccomp,
            ];
        }
        let found = Found {
            probed: Some(probed),
            ..Found::default()
        };
        assert_eq!(
            refused(sandbox, &found),
            Some(Refused {
                step: "namespaces",
                errno: Some("EPERM".to_owned()),
                causes: vec!["container", "seccomp"],
            })
        );
        assert_eq!(refused(ids, &found), None);
        assert_eq!(refused(space, &found), None);
        let mut probed = failed_at(Step::Mapping);
        if let Some(failed) = probed.failed.as_mut() {
            failed.errno = Some(4095);
        }
        let found = Found {
            probed: Some(probed),
            ..Found::default()
        };
        assert_eq!(refused(sandbox, &found), None);
        assert_eq!(
            refused(ids, &found),
            Some(Refused {
                step: "mapping",
                errno: Some("errno 4095".to_owned()),
                causes: Vec::new(),
            })
        );
        assert_eq!(refused(sandbox, &Found::default()), None);
    }

    /// Requirement: room, memory and the clock at every build's start:
    /// refused below 2 GiB, warned of below a first build's 10 GB, below a
    /// cold build's peak and with the clock unsynchronised (B3). Technique:
    /// boundary at each bound. Oracle: the row list, measurement 0017, the
    /// manual's first image.
    #[test]
    fn the_build_s_start_refuses_below_the_least_room_and_warns_of_the_rest() {
        let starting = |free: u64, memory: u64, clock: bool| Found {
            space: Some(("/cache".to_owned(), free)),
            memory: Some(memory),
            clock: Some(clock),
            ..Found::default()
        };
        assert_eq!(
            build_start(&starting(FIRST_BUILD, BUILD_MEMORY, true)),
            Ok(Vec::new())
        );
        let tight =
            build_start(&starting(FIRST_BUILD - 1, BUILD_MEMORY - 1, false)).expect("warned");
        assert_eq!(tight.len(), 3, "{tight:?}");
        assert!(tight[0].starts_with("build.space: the cache at /cache has 9.9 GB free"));
        assert!(
            tight[1]
                .starts_with("build.memory: 1197 MB available, and a cold build peaks at 1198 MB")
        );
        assert!(tight[2].starts_with("build.clock: the kernel says its clock is not"));
        assert_eq!(
            build_start(&starting(LEAST_SPACE, BUILD_MEMORY, true)).map(|said| said.len()),
            Ok(1)
        );
        let refused =
            build_start(&starting(LEAST_SPACE - 1, BUILD_MEMORY, true)).expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(
            refused.starts_with("build.space: the cache at /cache has 2.1 GB free")
                && refused.ends_with("--cache or XDG_CACHE_HOME"),
            "{refused}"
        );
        // Nothing found, nothing judged: no build is refused for a fact not
        // asked.
        assert_eq!(build_start(&Found::default()), Ok(Vec::new()));
    }

    /// Requirement: the doctor's rows of the trust store, the archive, the
    /// processor, KVM and the firmware (B3; Q-568: the archive through the
    /// proxy named). Technique: partition, each row held and short.
    /// Oracle: the row list.
    #[test]
    fn every_other_row_is_held_or_short_as_what_was_found_says() {
        let row = |id| requirement(id).expect("a row");
        let short = |id, found: &Found| matches!(judged(row(id), found), Outcome::Short { .. });
        let held = |id, found: &Found| matches!(judged(row(id), found), Outcome::Held { .. });
        let mut found = Found {
            trust_store: Some(Ok("a store".to_owned())),
            network: Some(vec![Reached {
                address: "http://archive/InRelease".to_owned(),
                through: Some("http://proxy:3128".to_owned()),
                refused: None,
            }]),
            processor: Some(true),
            kvm: Some(Kvm {
                refused: None,
                virtual_machine: false,
                in_the_group: true,
            }),
            firmware: Some(Vec::new()),
            ..Found::default()
        };
        for id in [
            "build.trust-store",
            "build.network",
            "host.cpu",
            "test.kvm",
            "test.firmware",
        ] {
            assert!(held(id, &found), "{id}");
        }
        assert_eq!(
            judged(row("build.network"), &found),
            Outcome::Held {
                found: "http://archive/InRelease through http://proxy:3128 answered".to_owned()
            }
        );
        found.trust_store = Some(Err("no trust store".to_owned()));
        found.network = Some(vec![Reached {
            address: "http://archive/InRelease".to_owned(),
            through: None,
            refused: Some("no answer".to_owned()),
        }]);
        found.processor = Some(false);
        found.kvm = Some(Kvm {
            refused: Some("Permission denied".to_owned()),
            virtual_machine: true,
            in_the_group: false,
        });
        found.firmware = Some(vec![("/usr/bin/swtpm".to_owned(), "swtpm".to_owned())]);
        for id in [
            "build.trust-store",
            "build.network",
            "host.cpu",
            "test.kvm",
            "test.firmware",
        ] {
            assert!(short(id, &found), "{id}");
        }
        assert_eq!(
            judged(row("build.network"), &found),
            Outcome::Short {
                found: "http://archive/InRelease directly did not answer: no answer".to_owned()
            }
        );
        match judged(row("test.kvm"), &found) {
            Outcome::Short { found } => assert_eq!(
                found,
                "/dev/kvm cannot be opened (Permission denied); the user is not in the group \
                 kvm; this machine is a virtual machine: its host has to pass virtualisation \
                 through (nested)"
            ),
            other => panic!("{other:?}"),
        }
        // Refused to a user in the group, on a machine of its own: the
        // answer alone, with neither hint.
        found.kvm = Some(Kvm {
            refused: Some("Permission denied".to_owned()),
            virtual_machine: false,
            in_the_group: true,
        });
        assert_eq!(
            judged(row("test.kvm"), &found),
            Outcome::Short {
                found: "/dev/kvm cannot be opened (Permission denied)".to_owned()
            }
        );
        assert_eq!(
            judged(row("test.firmware"), &found),
            Outcome::Short {
                found: "/usr/bin/swtpm is not there: Debian's swtpm installs it".to_owned()
            }
        );
        // Every row of a role, in the table's order; a reserved row says
        // its carrier.
        let build = role(Role::Build, &Found::default());
        assert_eq!(build.len(), 11);
        assert_eq!(build[0].1, Outcome::Reserved { row: "M15.55" });
        assert!(build[1..].iter().all(|(row, outcome)| {
            matches!(row.check, Check::Reserved { .. }) || *outcome == Outcome::NotAsked
        }));
        assert_eq!(role(Role::Test, &Found::default()).len(), 2);
    }

    /// Requirement: the memory available to a build is the machine's or
    /// its control group's room, the less (build-host #24). Technique:
    /// partition -- no group limit, a limit below the machine's, no
    /// meminfo. Oracle: proc(5) `MemAvailable`, cgroups(7) `memory.max`
    /// and `memory.current`.
    #[test]
    fn the_memory_available_is_the_machine_s_or_its_group_s_whichever_is_less() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let put = |path: &str, text: &str| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        assert_eq!(available_memory(root), None);
        put(
            "proc/meminfo",
            "MemTotal: 8000 kB\nMemAvailable:    4000 kB\n",
        );
        assert_eq!(available_memory(root), Some(4_096_000));
        put("proc/self/cgroup", "0::/user.slice/build\n");
        put("sys/fs/cgroup/user.slice/build/memory.max", "max\n");
        assert_eq!(available_memory(root), Some(4_096_000));
        put("sys/fs/cgroup/user.slice/build/memory.max", "3000000\n");
        put("sys/fs/cgroup/user.slice/build/memory.current", "1000000\n");
        assert_eq!(available_memory(root), Some(2_000_000));
        put("sys/fs/cgroup/user.slice/build/memory.current", "5000000\n");
        assert_eq!(available_memory(root), Some(0));
        // A parent's limit holds the group too: the least room of any.
        put("sys/fs/cgroup/user.slice/build/memory.current", "1000000\n");
        put("sys/fs/cgroup/user.slice/memory.max", "2500000\n");
        put("sys/fs/cgroup/user.slice/memory.current", "1500000\n");
        assert_eq!(available_memory(root), Some(1_000_000));
        put("sys/fs/cgroup/user.slice/memory.max", "max\n");
        assert_eq!(available_memory(root), Some(2_000_000));
        // A group whose use cannot be read limits nothing.
        put("sys/fs/cgroup/user.slice/memory.max", "2500000\n");
        put("sys/fs/cgroup/user.slice/memory.current", "unknown\n");
        assert_eq!(available_memory(root), Some(2_000_000));
        // Nothing above the hierarchy's root is read.
        put("sys/fs/memory.max", "1\n");
        put("sys/fs/memory.current", "0\n");
        assert_eq!(available_memory(root), Some(2_000_000));
        // This machine says something, and no more than it has.
        let here = available_memory(Path::new("/")).expect("this machine's");
        assert!(here > 0);
    }

    /// Requirement: `test.kvm` says why KVM does not open, with the hints
    /// the research's row adds -- a virtual machine (nested), the group
    /// kvm (B3). Technique: partition over the machine's files. Oracle:
    /// proc(5)'s `flags` and `Groups:`, group(5).
    #[test]
    fn kvm_is_read_with_whether_the_machine_is_virtual_and_the_user_in_its_group() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let put = |path: &str, text: &str| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        let nothing = super::kvm(root);
        assert!(nothing.refused.is_some());
        assert!(!nothing.virtual_machine && !nothing.in_the_group);
        put(
            "proc/cpuinfo",
            "processor\t: 0\nflags\t\t: fpu sse2 hypervisor avx2\n",
        );
        put("etc/group", "root:x:0:\nkvm:x:993:builder\n");
        put(
            "proc/self/status",
            "Name:\tatomos\nGid:\t1000\t1000\t1000\t1000\nGroups:\t27 993 \n",
        );
        put("dev/kvm", "");
        let read = super::kvm(root);
        assert_eq!(
            read,
            Kvm {
                refused: None,
                virtual_machine: true,
                in_the_group: true
            }
        );
        // Its own group is a group too; another's is not.
        put(
            "proc/self/status",
            "Gid:\t993\t993\t993\t993\nGroups:\t27\n",
        );
        assert!(super::kvm(root).in_the_group);
        put(
            "proc/self/status",
            "Gid:\t1000\t1000\t1000\t1000\nGroups:\t27\n",
        );
        assert!(!super::kvm(root).in_the_group);
        put("etc/group", "root:x:0:\n");
        assert!(!super::kvm(root).in_the_group);
    }

    /// Requirement: `docs/building.md`'s requirements are generated from
    /// the table (Q-318), its part from the mark on. Technique: equality of
    /// the page with what the generator writes, and partition: a page
    /// without the mark. Oracle: the page in the repository.
    #[test]
    fn the_page_s_requirements_are_the_table_s() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/building.md"
        ))
        .expect("the page");
        assert_eq!(page(&text).as_deref(), Some(text.as_str()));
        assert_eq!(page("# Building\n"), None);
        let documented = documented();
        for row in &REQUIREMENTS {
            assert!(
                documented.contains(&format!("| `{}` |", row.id)),
                "{}",
                row.id
            );
        }
        assert!(documented.contains("| not yet: roadmap M15.55 |"));
        assert!(documented.contains(Runs::PackageSteps.said()));
        assert!(documented.contains(Failing::Informs.said()));
    }
}
