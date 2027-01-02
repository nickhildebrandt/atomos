// SPDX-License-Identifier: Apache-2.0

//! The sweep of cargo's build directories (CONTRIBUTING.md §10;
//! measurements 0035 and 0096), which every whole run starts and ends with,
//! and every run that builds into them ([`crate::plan::Plan::sweeps`]), and
//! the run lock every run holds against it.
//!
//! Cargo removes nothing it built. A unit -- a target of a package,
//! compiled for one profile, feature set and dependency graph -- is a
//! directory of its own in the layout cargo 1.100 writes,
//! `build/<package>/<hash>/`, its outputs under `out/` and its fingerprints
//! under `fingerprint/`: one for each target it holds, `<kind>-<target>` and
//! `<kind>-<target>.json` (rustdoc's unit of a package with a library and a
//! program holds two). A changed dependency, feature or flag gives a unit a
//! new hash and leaves the old directory beside it; with a test program at
//! a hundred megabytes and more, the directory held 252 GB after eleven
//! days (the owner, 2026-10-17: never again). Stable cargo has no collector
//! for build directories (`cargo clean gc` reaches the global caches
//! alone), so this is the collector.
//!
//! **Used is what cargo read.** Every build reads the fingerprints of every
//! unit its plan names, fresh or not, and nothing of a unit it does not
//! name. The kernel notes a read in the file's access time; on `relatime`
//! only the first read after the file's change time, or a day after the last
//! one noted. So each sweep *arms* every fingerprint it keeps -- it sets the
//! access and modification times to what they are, which moves the change
//! time on -- so that the next read is noted. Hence two bounds on a unit's
//! last use, `r` being the time its fingerprints say: the first sweep after
//! `r`, since that sweep armed it and no read has been noted since; and `r`
//! plus a day. Before believing any of it the file system is asked: a file
//! in exactly the state arming leaves must note a read, or no read is noted
//! there (`noatime`) and nothing is removed for being unread.
//!
//! **What goes** ([`verdicts`]), in each profile directory, with cargo's own
//! lock on it held ([`profile`]), so that no build runs while a unit goes:
//!
//! - *superseded*: a unit of a workspace member (of either workspace) whose
//!   last use was more than an hour ago, before which no unit of its slot had
//!   been compiled, but after which one was -- the slot being the package,
//!   the targets, their kinds and the record's features, target, path,
//!   compile kind, flags and configuration, not its profile's hash, which a
//!   changed lint changes for every member ([`units::SLOT_FIELDS`]), and
//!   whether the unit is a check or a build ([`units::metadata_only`]). Two
//!   units of one slot that builds use alternately are both read between two
//!   sweeps, and both kept;
//! - *unused*: any unit whose last use is more than the days given ago;
//! - *incomplete*: a unit with no fingerprint -- a build stopped in it --
//!   left for an hour;
//! - a unit's incremental state with the unit it belongs to: the one whose
//!   invocation and fingerprint frame its newest finished session. A state
//!   that matches no unit, or more than one, or a crate one of whose units'
//!   last build failed, is judged by age alone;
//! - what cargo 1.99 laid out (`deps/`, `.fingerprint/`,
//!   `build/<crate>-<hash>`) once nothing in it has been read for the days
//!   given.
//!
//! Past the limit in gigabytes after a sweep, the days are two.
//!
//! **What a sweep keeps away from.** Programs that run after cargo let go of
//! its lock: `cargo test`'s and `cargo run`'s run phase, and every stage of
//! the CI that runs or reads the programs cargo named. A run of the CI holds
//! `target/.atomos-run-lock` shared from its start to its end ([`hold`]),
//! and a sweep takes it alone, before it reads or removes anything, or
//! sweeps nothing; a sweep also sweeps nothing while a cargo command works
//! in the repository or a program of the build directories runs -- but the
//! sweeping run's own two processes, the driver and its reaper
//! ([`crate::reaper`]): they run the program cargo copied up into
//! `target/tooling` from the unit it read as the run started -- the newest
//! of its slot then, and read within the days -- and a removed unit's link
//! would leave that copy standing all the same. It
//! removes nothing either when the clock went back -- a sweep recorded after
//! now -- or moved against the time since boot, and stops removing at a hard
//! bound on its runtime. It follows no symbolic link ([`units`]).

pub mod lock;
pub mod profile;
pub mod units;
pub mod verdicts;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, FileTimes, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use atomos_lexical_path::lexically_normal;
use atomos_quantity_notation::{Notation, Stored};
use atomos_syscall_process::locked::Locked;

use self::lock::{Kind, opened, tried};
use self::profile::{BOUND, Budget, Count, LOCK_WAIT, seconds, sweep_profile};
use self::units::{is_directory, is_file, listing, status, walk};
use self::verdicts::{DAY, Reason};
use crate::deps::metadata;
use crate::process::Program;

/// Past this many days unread, any unit goes.
pub const SWEEP_DAYS: u32 = 3;

/// Past this, in gigabytes, after a sweep, what has not been read for two
/// days goes too: the directory's bound when the last days' builds made
/// more than usual.
pub const SWEEP_LIMIT_GB: u64 = 100;

/// What a measurement or a manual run left under `target/manual` is a run's
/// own scratch, never read by a build: gone once nobody touched it for this
/// many days.
pub const MANUAL_DAYS: u32 = 7;

/// The lock every run of the CI holds shared, under `<repository>/target`.
pub const RUN_LOCK: &str = ".atomos-run-lock";

/// How long a run waits for a sweep that holds the run lock: the sweep's
/// bound, its wait for builds, and a minute.
pub const HOLD_WAIT: Duration = BOUND
    .saturating_add(LOCK_WAIT)
    .saturating_add(Duration::from_secs(60));

/// The variables that point cargo at a build directory.
const DIRECTORY_VARIABLES: [&str; 3] = [
    "CARGO_TARGET_DIR=",
    "CARGO_BUILD_TARGET_DIR=",
    "CARGO_BUILD_BUILD_DIR=",
];

/// The clock as a sweep reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Clock {
    /// The clock's time, in seconds since 1970.
    pub wall: f64,
    /// The boot's identity; empty where it could not be read.
    pub boot: String,
    /// The time since boot, in seconds.
    pub since_boot: f64,
}

/// What a sweep learns of the machine and does to it: every time its rules
/// read, whether reads are noted, the clock, and a tree's removal. The
/// machine's own ([`System`]) for a sweep; planted ones for its tests,
/// which judge what they planted whatever reads a planted file afterwards,
/// and refuse a removal where a case asks.
pub trait Machine {
    /// A path's access and modification times, in seconds since 1970,
    /// `found` being its status.
    fn times(&self, path: &Path, found: &Metadata) -> (f64, f64);

    /// Whether the file system notes the read a sweep relies on, asked of
    /// `probe`, a file of the directory swept.
    fn reads_noted(&self, probe: &Path) -> bool;

    /// The clock now.
    fn clock(&self) -> Clock;

    /// A tree removed, as [`profile::remove`] removes one.
    ///
    /// # Errors
    ///
    /// What kept it from being removed.
    fn remove(&self, path: &Path) -> Result<(), std::io::Error>;
}

/// The machine's own.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Machine for System {
    fn times(&self, _path: &Path, found: &Metadata) -> (f64, f64) {
        times_of(found)
    }

    fn reads_noted(&self, probe: &Path) -> bool {
        reads_noted(probe, |path| {
            let mut byte = [0_u8; 1];
            File::open(path).and_then(|mut file| file.read(&mut byte).map(drop))
        })
    }

    fn clock(&self) -> Clock {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_or_default(|boot| boot.trim().to_owned());
        let since_boot = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|uptime| uptime.split_whitespace().next()?.parse().ok())
            .unwrap_or(0.0);
        Clock {
            wall: seconds(SystemTime::now()),
            boot,
            since_boot,
        }
    }

    fn remove(&self, path: &Path) -> Result<(), std::io::Error> {
        profile::remove(path)
    }
}

/// A status's access and modification times, in seconds since 1970.
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "seconds since 1970 and nanoseconds are far below 2^52; a sweep reads times to the second"
)]
pub fn times_of(found: &Metadata) -> (f64, f64) {
    let at = |seconds: i64, nanoseconds: i64| seconds as f64 + nanoseconds as f64 / 1e9;
    (
        at(found.atime(), found.atime_nsec()),
        at(found.mtime(), found.mtime_nsec()),
    )
}

/// Whether the file system notes a read, `read` once of `probe`: the probe
/// left as arming leaves a fingerprint -- read an hour ago, written two
/// hours ago, its change time now. Relatime's other two rules do not apply
/// -- the access is newer than the modification and not a day old -- so a
/// read is noted only by the change-time rule that arming relies on. The
/// probe is made where it is not there, and is no read noted where
/// something else is there. It is made by an open for writing, which the
/// standard library alone allows (the script's `mknod` it has not): a
/// scanner that reads a file once it is closed after writing -- the build
/// VMs' Defender (roadmap M0.54) -- reads it before its times are set,
/// and a read of it after them is noted only where the file system notes
/// reads, so it cannot make the answer wrong.
pub fn reads_noted(probe: &Path, read: impl Fn(&Path) -> Result<(), std::io::Error>) -> bool {
    if status(probe).is_none()
        && std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(probe)
            .is_err()
    {
        return false;
    }
    if !is_file(probe) {
        return false;
    }
    let now = SystemTime::now();
    let set = File::open(probe).and_then(|file| {
        file.set_times(
            FileTimes::new()
                .set_accessed(now - Duration::from_secs(3600))
                .set_modified(now - Duration::from_secs(7200)),
        )
    });
    let accessed = || status(probe).and_then(|found| found.accessed().ok());
    let before = accessed();
    set.is_ok() && read(probe).is_ok() && before.is_some() && accessed() > before
}

/// Each process that can be asked: its ID, its program, its working
/// directory and what it names -- its arguments, and the build directories
/// its environment points cargo at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// Its ID.
    pub id: u32,
    /// Its program's path.
    pub program: String,
    /// Its working directory.
    pub directory: String,
    /// Its arguments but the first, and the build directories its
    /// environment names.
    pub named: Vec<String>,
}

/// Every process of the machine that can be asked, from `/proc`.
#[must_use]
pub fn processes() -> Vec<Process> {
    let mut table = Vec::new();
    for name in listing(Path::new("/proc")) {
        let Ok(id) = name.parse::<u32>() else {
            continue;
        };
        let at = Path::new("/proc").join(&name);
        let read = || -> Result<Process, std::io::Error> {
            let program = std::fs::read_link(at.join("exe"))?;
            let directory = std::fs::read_link(at.join("cwd"))?;
            let arguments = std::fs::read(at.join("cmdline"))?;
            let environment = std::fs::read(at.join("environ"))?;
            let words = |bytes: &[u8]| -> Vec<String> {
                bytes
                    .split(|byte| *byte == 0)
                    .map(|word| String::from_utf8_lossy(word).into_owned())
                    .collect()
            };
            let pointed = words(&environment).into_iter().filter_map(|each| {
                DIRECTORY_VARIABLES
                    .iter()
                    .any(|variable| each.starts_with(variable))
                    .then(|| each.split_once('=').map(|(_, value)| value.to_owned()))?
            });
            let named = words(&arguments)
                .into_iter()
                .skip(1)
                .chain(pointed)
                .filter(|each| !each.is_empty())
                .collect();
            Ok(Process {
                id,
                program: program.to_string_lossy().into_owned(),
                directory: directory.to_string_lossy().into_owned(),
                named,
            })
        };
        if let Ok(process) = read() {
            table.push(process);
        }
    }
    table
}

/// Whether `path` is `top` or inside it, as text.
fn within(path: &str, top: &str) -> bool {
    path == top || path.starts_with(&format!("{}/", top.trim_end_matches('/')))
}

/// A path's real place, or itself where it has none.
fn real(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_owned())
        .to_string_lossy()
        .into_owned()
}

/// The processes a sweep must keep away from, said: a cargo command that
/// works in the repository, whose programs may run after it let go of its
/// lock, and a program of the build directories that runs. The run's `own`
/// processes -- the driver and its reaper, each running the driver's
/// program, which cargo built into `target/tooling` -- are none of them;
/// every other process is, whatever program it runs, the driver's of
/// another run or an orphan handed to this run's reaper among them.
#[must_use]
pub fn users(repository: &Path, roots: &[PathBuf], table: &[Process], own: &[u32]) -> Vec<String> {
    let top = real(repository);
    let places: Vec<String> = roots.iter().map(|root| real(root)).collect();
    let mut found = Vec::new();
    for process in table {
        if own.contains(&process.id) {
            continue;
        }
        let program = process
            .program
            .strip_suffix(" (deleted)")
            .unwrap_or(&process.program);
        let name = program.rsplit('/').next().unwrap_or(program);
        if places.iter().any(|place| within(program, place)) {
            found.push(format!("{} runs {program}", process.id));
            continue;
        }
        if name != "cargo" && !name.starts_with("cargo-") {
            continue;
        }
        let directory = Path::new(&process.directory);
        let mut paths = vec![process.directory.clone()];
        paths.extend(
            process
                .named
                .iter()
                .filter(|each| each.contains('/'))
                .map(|each| {
                    let value = each
                        .split_once('=')
                        .map_or(each.as_str(), |(_, value)| value);
                    lexically_normal(&directory.join(value))
                        .to_string_lossy()
                        .into_owned()
                }),
        );
        if paths.iter().any(|path| within(path, &top)) {
            found.push(format!(
                "{} ({name}) works in {}",
                process.id, process.directory
            ));
        }
    }
    found
}

/// The profile directories under a build directory: each holds cargo's
/// lock, three levels down at most (`llvm-cov-continuous/<build>/debug`). Not
/// searched: what is inside one, and what is deeper -- a run's scratch,
/// whatever it holds. No link followed.
#[must_use]
pub fn profiles(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![(root.to_owned(), 0_usize)];
    while let Some((here, depth)) = pending.pop() {
        if is_file(&here.join(".cargo-lock")) {
            found.push(here);
            continue;
        }
        if depth >= 3 {
            continue;
        }
        for name in listing(&here) {
            let next = here.join(name);
            if is_directory(&next) {
                pending.push((next, depth + 1));
            }
        }
    }
    found.sort();
    found
}

/// The bytes a tree takes on disk, each file once however many links;
/// the root itself not counted.
#[must_use]
pub fn on_disk(root: &Path) -> u64 {
    let mut seen = BTreeSet::new();
    walk(root)
        .iter()
        .filter(|(_, found)| seen.insert((found.dev(), found.ino())))
        .map(|(_, found)| found.blocks() * 512)
        .sum()
}

/// What a count says, `days` the days the unused were judged by, after
/// the word the counts are said in the order of: the reason's, ` incremental`
/// after it for a state, as the script named and sorted them.
fn words(count: &Count, days: u32) -> (&'static str, String) {
    match count {
        Count::Gone(Reason::Superseded, false) => (
            "superseded",
            "superseded unit(s) of the workspace's crates".to_owned(),
        ),
        Count::Gone(Reason::Unused, false) => {
            ("unused", format!("unit(s) no build read for {days} days"))
        }
        Count::Gone(Reason::Incomplete, false) => {
            ("incomplete", "unit(s) a stopped build left".to_owned())
        }
        Count::Gone(Reason::Superseded, true) => (
            "superseded incremental",
            "incremental state(s) of superseded units".to_owned(),
        ),
        Count::Gone(Reason::Unused, true) => (
            "unused incremental",
            format!("incremental state(s) of units unused, or not compiled into, for {days} days"),
        ),
        Count::Gone(Reason::Incomplete, true) => (
            "incomplete incremental",
            "incremental state(s) of units a stopped build left".to_owned(),
        ),
        Count::Former => ("former", "part(s) of cargo 1.99's layout".to_owned()),
        Count::Unremovable => (
            "unremovable",
            "unit(s) that could not be removed".to_owned(),
        ),
        Count::Bound | Count::Unnoted | Count::Clock(_) => ("", String::new()),
    }
}

/// A path as the repository names it.
fn named(path: &Path, repository: &Path) -> String {
    match path.strip_prefix(repository) {
        Ok(inside) if inside.as_os_str().is_empty() => ".".to_owned(),
        Ok(inside) => inside.display().to_string(),
        Err(_) => path.display().to_string(),
    }
}

/// One build directory swept: what it said, a line each.
fn sweep_root(
    repository: &Path,
    root: &Path,
    days: u32,
    limit: u64,
    members: &BTreeSet<String>,
    budget: &mut Budget,
    machine: &dyn Machine,
) -> Vec<String> {
    let name = named(root, repository);
    if !is_directory(root) {
        return vec![format!(
            "{name}: a symbolic link, not a directory; not swept"
        )];
    }
    let before = on_disk(root);
    let mut totals: BTreeMap<Count, usize> = BTreeMap::new();
    let (mut busy, mut notes): (Vec<String>, BTreeSet<String>) = (Vec::new(), BTreeSet::new());
    let mut used_days = days;
    let passes: &[u32] = if days > 2 { &[days, 2] } else { &[days] };
    for pass in passes {
        used_days = *pass;
        for profile in profiles(root) {
            let here = named(&profile, repository);
            if busy.contains(&here) {
                continue;
            }
            let Some(counts) = sweep_profile(&profile, *pass, members, budget, machine) else {
                busy.push(here);
                continue;
            };
            for (count, number) in counts {
                match count {
                    Count::Unnoted => {
                        notes.insert(format!(
                            "{here}: the file system notes no read (noatime), so no unit is known unused; only what stopped builds left was removed"
                        ));
                    }
                    Count::Clock(why) => {
                        notes.insert(format!("{here}: {why}; nothing removed"));
                    }
                    Count::Bound => {
                        notes.insert(format!(
                            "{here}: the sweep reached its bound of {} s",
                            BOUND.as_secs()
                        ));
                    }
                    other => *totals.entry(other).or_default() += number,
                }
            }
        }
        if on_disk(root) <= limit.saturating_mul(1_000_000_000) {
            break;
        }
    }
    let after = on_disk(root);
    let mut counted: Vec<(&str, String)> = totals
        .iter()
        .map(|(count, number)| {
            let (word, phrase) = words(count, used_days);
            (word, format!("{number} {phrase}"))
        })
        .collect();
    counted.sort();
    let said: Vec<String> = counted.into_iter().map(|(_, said)| said).collect();
    let mut lines = vec![format!(
        "{name}: {}, after removing {}{}",
        Stored(after).written(&Notation::ENGLISH),
        Stored(before.saturating_sub(after)).written(&Notation::ENGLISH),
        if said.is_empty() {
            String::new()
        } else {
            format!(": {}", said.join(", "))
        }
    )];
    lines.extend(
        busy.iter()
            .map(|each| format!("{each}: a build held it past the sweep's wait; not swept")),
    );
    lines.extend(notes);
    lines
}

/// The run lock's file under `<repository>/target`, opened; the directory
/// made if need be.
///
/// # Errors
///
/// Where the directory cannot be made, or the lock is no regular file.
pub fn run_lock(repository: &Path) -> Result<File, std::io::Error> {
    let directory = repository.join("target");
    std::fs::create_dir_all(&directory)?;
    opened(&directory.join(RUN_LOCK), true)
}

atomos_error::error! {
    /// Why a sweep did not take the run lock alone, and so swept nothing.
    #[derive(Debug)]
    enum Untaken {
        /// The lock's file could not be opened.
        #[error("not swept: target/{RUN_LOCK} could not be opened")]
        Unopened(#[source] std::io::Error),
        /// A run of the CI in the worktree holds it.
        #[error("not swept: a run of the CI in this worktree holds target/{RUN_LOCK}")]
        Held,
        /// The kernel refused to lock it.
        #[error("not swept: target/{RUN_LOCK} could not be locked")]
        Refused(#[source] std::io::Error),
    }
}

/// The run lock taken alone for a sweep.
///
/// # Errors
///
/// [`Untaken`], why it was not.
fn alone(repository: &Path) -> Result<Locked, Untaken> {
    let lock = run_lock(repository).map_err(Untaken::Unopened)?;
    tried(lock, Kind::Exclusive)
        .map_err(Untaken::Refused)?
        .ok_or(Untaken::Held)
}

/// Each root swept within `budget`, and what it said, a line each:
/// `members` are the workspaces' members' package names, `table` the
/// machine's processes, `own` the IDs of the run's own among them
/// ([`users`]). The run lock is taken alone first, and held to the end.
#[must_use]
pub fn sweep(
    repository: &Path,
    limits: (u32, u64),
    roots: &[PathBuf],
    read: (&BTreeSet<String>, &[Process], &[u32]),
    budget: Budget,
    machine: &dyn Machine,
) -> Vec<String> {
    match alone(repository) {
        Ok(held) => {
            let lines = sweep_alone(repository, limits, roots, read, budget, machine);
            drop(held);
            lines
        }
        Err(untaken) => vec![atomos_error::said(&untaken)],
    }
}

/// [`sweep`], the run lock held alone already.
fn sweep_alone(
    repository: &Path,
    (days, limit): (u32, u64),
    roots: &[PathBuf],
    (members, table, own): (&BTreeSet<String>, &[Process], &[u32]),
    mut budget: Budget,
    machine: &dyn Machine,
) -> Vec<String> {
    let found = users(repository, roots, table, own);
    if !found.is_empty() {
        let more = found.len().saturating_sub(5);
        let shown: Vec<&str> = found.iter().take(5).map(String::as_str).collect();
        return vec![format!(
            "not swept: programs may use units after cargo let go of its lock: {}{}",
            shown.join("; "),
            if more > 0 {
                format!("; and {more} more")
            } else {
                String::new()
            }
        )];
    }
    roots
        .iter()
        .flat_map(|root| sweep_root(repository, root, days, limit, members, &mut budget, machine))
        .collect()
}

/// The packages of the repository's workspaces -- its own and `fuzz/` --
/// as cargo names them, by the driver's one reader of `cargo metadata`
/// (its members alone, [`metadata::members`]).
///
/// # Errors
///
/// [`metadata::Error`], what kept cargo from saying them.
pub fn members(repository: &Path) -> Result<BTreeSet<String>, metadata::Error> {
    members_by(&Program::cargo(), repository)
}

/// [`members`], as `cargo` says them.
fn members_by(cargo: &Program, repository: &Path) -> Result<BTreeSet<String>, metadata::Error> {
    let mut names = BTreeSet::new();
    for (directory, project) in [
        (repository.to_path_buf(), "the workspace"),
        (repository.join("fuzz"), "the fuzz targets"),
    ] {
        if !is_file(&directory.join("Cargo.toml")) {
            continue;
        }
        let said = metadata::members(&directory, project, cargo)?;
        names.extend(said.members().map(|package| package.name.clone()));
    }
    Ok(names)
}

/// What a measurement or a manual run left under `target/manual`, gone
/// once nothing of it has been touched for `days` days: each entry by the
/// newest modification in it.
pub fn scratch_removed(repository: &Path, days: u32) {
    let manual = repository.join("target/manual");
    let horizon = seconds(SystemTime::now()) - f64::from(days) * DAY;
    for name in listing(&manual) {
        let entry = manual.join(name);
        let newest = status(&entry).map_or(f64::MAX, |found| {
            walk(&entry)
                .iter()
                .map(|(_, below)| times_of(below).1)
                .fold(times_of(&found).1, f64::max)
        });
        if newest < horizon {
            let _ = profile::remove(&entry);
        }
    }
}

/// The build directories swept, as a run that sweeps them starts and ends
/// ([`crate::plan::Plan::sweeps`]): the workspaces' members named, from
/// their manifests; then the run lock taken alone, and the sweep's bound
/// counted from there, so that a run waiting for it waits no longer than
/// [`HOLD_WAIT`]; then the manual runs' scratch, then `target/`,
/// `fuzz/target/` and `fuzz/target-afl/`, the machine as it is, `own` the
/// IDs of the run's own processes ([`users`]) -- a sweep another run keeps
/// off removes nothing. What it says, a line each.
#[must_use]
pub fn swept(repository: &Path, own: &[u32]) -> Vec<String> {
    let members = members(repository);
    let held = match alone(repository) {
        Ok(held) => held,
        Err(untaken) => return vec![atomos_error::said(&untaken)],
    };
    let budget = Budget::fresh(asked_to_end);
    scratch_removed(repository, MANUAL_DAYS);
    let roots: Vec<PathBuf> = ["target", "fuzz/target", "fuzz/target-afl"]
        .iter()
        .map(|root| repository.join(root))
        .filter(|root| status(root).is_some())
        .collect();
    let lines = match members {
        Ok(members) => sweep_alone(
            repository,
            (SWEEP_DAYS, SWEEP_LIMIT_GB),
            &roots,
            (&members, &processes(), own),
            budget,
            &System,
        ),
        Err(unnamed) => vec![format!(
            "the build directories are not swept: the workspace's members could not be named: {}",
            atomos_error::said(&unnamed)
        )],
    };
    drop(held);
    lines
}

/// Whether the driver was asked to end: a signal it noted.
fn asked_to_end() -> bool {
    atomos_syscall_process::process::noted_signal().is_some()
}

atomos_error::error! {
    /// Why a run could not hold its build directories.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Unheld {
        /// The run lock could not be opened, or the kernel refused it: no
        /// holder to wait for.
        #[error("target/{RUN_LOCK} could not be opened and locked: {0}")]
        Unopened(String),
        /// A sweep held it past the wait.
        #[error("a sweep held target/{RUN_LOCK} for more than {} s", .0.as_secs())]
        Swept(Duration),
        /// The run was asked to end, by this signal, while it waited.
        #[error("the run was asked to end by signal {0} while it waited for the run lock")]
        Interrupted(i32),
    }
}

/// The run lock held shared for a run, so that no sweep takes away the
/// programs it runs: waited for up to `wait` while a sweep holds it, and
/// given up where `ended` says the run was asked to end, by which signal.
///
/// # Errors
///
/// [`Unheld`], where it could not be held.
pub fn hold(
    repository: &Path,
    wait: Duration,
    ended: impl Fn() -> Option<i32>,
) -> Result<Locked, Unheld> {
    let deadline = Instant::now() + wait;
    loop {
        let taken = run_lock(repository)
            .and_then(|file| tried(file, Kind::Shared))
            .map_err(|error| Unheld::Unopened(atomos_error::said(&error)))?;
        if let Some(held) = taken {
            return Ok(held);
        }
        if let Some(signal) = ended() {
            return Err(Unheld::Interrupted(signal));
        }
        if Instant::now() >= deadline {
            return Err(Unheld::Swept(wait));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the run lock a sweep holds, every 50 ms, and of the signals noted; the events would be the lock itself, waited for by a blocking flock(2) on a thread of its own, and the signal, read from a signal descriptor"
        )]
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::lock::{Kind, tried};
    use super::profile::Count;
    use super::verdicts::Reason;
    use super::{
        Machine, Process, System, Unheld, Untaken, hold, members_by, named, on_disk, processes,
        profiles, run_lock, users, within, words,
    };
    use crate::deps::metadata;
    use crate::process::Program;

    /// A process of the table.
    fn process(id: u32, program: &str, directory: &str, named: &[&str]) -> Process {
        Process {
            id,
            program: program.to_owned(),
            directory: directory.to_owned(),
            named: named.iter().map(|each| (*each).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-CI-34. Technique: partition of the build directories
    /// the plan names below `target/`. Oracle: specification -- each is a
    /// profile directory of the `target` root the sweep sweeps, so that
    /// its size counts toward the root's limit and what it built ages out
    /// as the rest of the root's does: the test programs', the flakes
    /// rounds', clippy's three directories of its own and the rustdoc
    /// stage's beside cargo's own.
    #[test]
    fn every_build_directory_the_plan_names_is_swept_with_the_target_root() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let named = [
            crate::plan::TARGET,
            crate::plan::TESTS,
            crate::plan::FLAKES,
            crate::plan::CLIPPY_PRODUCT,
            crate::plan::CLIPPY_FUZZ,
            crate::plan::CLIPPY_PANICS,
            crate::plan::RUSTDOC_EDITED,
        ];
        for build in named {
            let profile = root.join(build).join("debug");
            std::fs::create_dir_all(&profile).expect("made");
            std::fs::write(profile.join(".cargo-lock"), b"").expect("written");
        }
        let mut expected: Vec<_> = named
            .iter()
            .map(|build| root.join(build).join("debug"))
            .collect();
        expected.sort();
        assert_eq!(profiles(&root.join(crate::plan::TARGET)), expected);
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A sweep keeps away from cargo working in the repository however it
    /// is pointed there -- its directory, a manifest's path, the build
    /// directory named -- and from a program of the build directory, and
    /// from no other process.
    #[test]
    fn a_sweep_keeps_away_from_what_uses_the_repository_and_nothing_else() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().canonicalize().expect("real");
        let at = |path: &str| format!("{}/{path}", root.display());
        let target = [root.join("target")];
        let table = [
            process(1, "/usr/bin/cargo", &at("crates/x"), &[]),
            process(
                2,
                "/usr/bin/cargo",
                "/",
                &[&format!("--manifest-path={}", at("Cargo.toml"))],
            ),
            process(3, "/usr/bin/cargo-clippy", "/", &[&at("target")]),
            process(
                4,
                &format!("{} (deleted)", at("target/debug/program")),
                "/",
                &[],
            ),
            process(
                5,
                "/usr/bin/cargo",
                "/srv",
                &["--manifest-path=/srv/Cargo.toml", "x"],
            ),
            process(6, "/usr/bin/bash", &at(""), &[]),
            process(7, "/usr/bin/cargo", "/srv", &["../../x/../y"]),
            process(8, "/usr/bin/cargo", &at(""), &[]),
        ];
        assert_eq!(
            users(&root, &target, &table, &[8]),
            [
                format!("1 (cargo) works in {}", at("crates/x")),
                "2 (cargo) works in /".to_owned(),
                "3 (cargo-clippy) works in /".to_owned(),
                format!("4 runs {}", at("target/debug/program")),
            ]
        );
    }

    /// Verifies: REQ-CI-34. Technique: partition -- the run's own two
    /// processes, another run's driver, and the set without the reaper.
    /// Oracle: specification (decision 0200, the reaper: a run of the CI is
    /// two processes, the reaper `cargo xtask test` is and the driver it
    /// starts as its child, both the program cargo built into
    /// `target/tooling`). A sweep keeps away from neither of the run's own,
    /// and from every other process of that program; a set that leaves the
    /// reaper out names it, which kept each of the 5,411 gate runs of
    /// 2026-12-28 to 2027-01-01 that wrote a sweep line from sweeping
    /// (buildspeed-r61).
    #[test]
    fn a_sweep_keeps_away_from_no_process_of_its_own_run_and_from_every_other() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().canonicalize().expect("real");
        let program = format!("{}/target/tooling/atomos-xtask", root.display());
        let target = [root.join("target")];
        let (reaper, driver, other) = (40, 41, 42);
        let run = [
            process(
                reaper,
                &program,
                &root.display().to_string(),
                &["xtask", "ci"],
            ),
            process(driver, &program, &root.display().to_string(), &["ci"]),
        ];
        assert_eq!(
            users(&root, &target, &run, &[driver, reaper]),
            [] as [String; 0]
        );
        let beside = [run.as_slice(), &[process(other, &program, "/", &["ci"])]].concat();
        assert_eq!(
            users(&root, &target, &beside, &[driver, reaper]),
            [format!("{other} runs {program}")]
        );
        assert_eq!(
            users(&root, &target, &run, &[driver]),
            [format!("{reaper} runs {program}")]
        );
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A path is within a directory when it is the directory or under it,
    /// never when it only begins as the directory's name does (its `.` and
    /// `..` resolved by `atomos_lexical_path`, whose tests hold it).
    #[test]
    fn a_path_is_within_its_directory_only_as_a_whole_name() {
        assert!(within("/a/b", "/a/b"));
        assert!(within("/a/b/c", "/a/b/"));
        assert!(!within("/a/bc", "/a/b"));
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// The machine's table holds a process as it is: its program, its
    /// directory, its arguments and the build directory its environment
    /// names.
    #[test]
    fn the_machine_s_table_holds_a_process_as_it_is() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let real = directory.path().canonicalize().expect("real");
        let pointed = real.join("target").display().to_string();
        let running = real.join("running");
        atomos_testkit::told::pipe(&running);
        // A program that reads the named pipe its argument names: it opens
        // it once it runs, after the kernel has set its command line and
        // environment -- which the end of the close-on-exec pipe the
        // standard library's spawn waits for does not say, as the kernel
        // closes it before it sets them (`execve(2)`). The test's open for
        // writing returns as the reader opens (`fifo(7)`): that is its word.
        // Where it never opens, the opener stays blocked as `told::told`'s
        // reader does and the test fails at its bound.
        let mut child = atomos_testkit::run::command("/bin/cat")
            .arg(&running)
            .arg("-")
            .env("CARGO_TARGET_DIR", &pointed)
            .current_dir(&real)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("started");
        let (opened, open) = std::sync::mpsc::channel();
        let writing = running.clone();
        std::thread::spawn(move || {
            let _ = opened.send(std::fs::OpenOptions::new().write(true).open(writing));
        });
        let held = open
            .recv_timeout(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("the program's open of the pipe, its word that it runs")
            .expect("the pipe opened for writing");
        let row = processes().into_iter().find(|each| each.id == child.id());
        // The pipe's end: the program reads it out and ends.
        drop(held);
        let ended = child.wait().expect("the program ended");
        assert!(ended.success(), "{ended}");
        let row = row.expect("the child is seen as it is");
        let program = std::fs::canonicalize("/bin/cat").expect("real");
        assert_eq!(row.program, program.display().to_string());
        assert_eq!(row.directory, real.display().to_string());
        assert_eq!(
            row.named,
            [running.display().to_string(), "-".to_owned(), pointed]
        );
    }

    /// Verifies: REQ-CI-36. Technique: partition. Oracle: specification.
    /// A sweep that does not take the run lock alone says why: a run holds
    /// it, or the kernel refused it, said with its cause -- never the one
    /// for the other.
    #[test]
    fn a_sweep_not_taken_says_whether_a_run_holds_the_lock_or_the_kernel_refused() {
        assert_eq!(
            atomos_error::said(&Untaken::Held),
            "not swept: a run of the CI in this worktree holds target/.atomos-run-lock"
        );
        let refused = std::io::Error::from(std::io::ErrorKind::OutOfMemory);
        let cause = atomos_error::said(&refused);
        assert_eq!(
            atomos_error::said(&Untaken::Refused(refused)),
            format!("not swept: target/.atomos-run-lock could not be locked: {cause}")
        );
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// Each count that is said is said in its words, the unused with the
    /// days they were judged by, after the word the script sorted it by;
    /// what holds a sweep back is said apart.
    #[test]
    fn each_count_is_said_in_its_words() {
        let said: Vec<(&str, String)> = [
            Count::Gone(Reason::Superseded, false),
            Count::Gone(Reason::Unused, false),
            Count::Gone(Reason::Incomplete, false),
            Count::Gone(Reason::Superseded, true),
            Count::Gone(Reason::Unused, true),
            Count::Gone(Reason::Incomplete, true),
            Count::Former,
            Count::Unremovable,
            Count::Bound,
        ]
        .iter()
        .map(|count| words(count, 2))
        .collect();
        assert_eq!(
            said,
            [
                ("superseded", "superseded unit(s) of the workspace's crates"),
                ("unused", "unit(s) no build read for 2 days"),
                ("incomplete", "unit(s) a stopped build left"),
                (
                    "superseded incremental",
                    "incremental state(s) of superseded units"
                ),
                (
                    "unused incremental",
                    "incremental state(s) of units unused, or not compiled into, for 2 days"
                ),
                (
                    "incomplete incremental",
                    "incremental state(s) of units a stopped build left"
                ),
                ("former", "part(s) of cargo 1.99's layout"),
                ("unremovable", "unit(s) that could not be removed"),
                ("", ""),
            ]
            .map(|(word, phrase)| (word, phrase.to_owned()))
        );
    }

    /// Verifies: REQ-CI-36. Technique: state-transition. Oracle: specification.
    /// A run holds the run lock shared beside another run;
    /// while a sweep holds it alone, a run waits and gives up past its
    /// wait or once asked to end; and a run lock that is no file is none.
    #[test]
    fn a_run_holds_the_lock_beside_runs_and_waits_for_a_sweep() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let first = hold(root, Duration::ZERO, || None).expect("held");
        let second = hold(root, Duration::ZERO, || None).expect("held beside it");
        drop((first, second));
        let sweep = tried(run_lock(root).expect("opened"), Kind::Exclusive)
            .expect("asked")
            .expect("taken");
        assert_eq!(
            hold(root, Duration::from_millis(120), || None).map(drop),
            Err(Unheld::Swept(Duration::from_millis(120)))
        );
        assert_eq!(
            hold(root, Duration::from_secs(60), || Some(15)).map(drop),
            Err(Unheld::Interrupted(15))
        );
        drop(sweep);
        assert!(hold(root, Duration::ZERO, || None).is_ok());
        let other = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(other.path().join("target/.atomos-run-lock")).expect("made");
        assert!(matches!(
            hold(other.path(), Duration::ZERO, || None),
            Err(Unheld::Unopened(_))
        ));
        assert_eq!(
            Unheld::Swept(Duration::from_mins(12)).to_string(),
            "a sweep held target/.atomos-run-lock for more than 720 s"
        );
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// The machine's clock says the time since 1970 and since boot, and its
    /// times are a file's own.
    #[test]
    fn the_machine_s_own_senses_are_its_own() {
        let clock = System.clock();
        assert!(clock.wall > 1.7e9 && clock.since_boot > 0.0 && clock.boot.len() == 36);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("file");
        std::fs::write(&file, "x").expect("written");
        let found = std::fs::symlink_metadata(&file).expect("there");
        assert_eq!(System.times(&file, &found), super::times_of(&found));
        assert!(on_disk(directory.path()) > 0);
        assert!(System.reads_noted(&directory.path().join("probe")));
        System.remove(&file).expect("removed");
        assert!(!file.exists());
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A path is said as the repository names it: the repository itself as
    /// `.`, what is in it from its root, and what is outside it whole.
    #[test]
    fn a_path_is_said_as_the_repository_names_it() {
        let repository = Path::new("/srv/repository");
        assert_eq!(named(repository, repository), ".");
        assert_eq!(
            named(&repository.join("target/debug"), repository),
            "target/debug"
        );
        assert_eq!(named(Path::new("/srv/other"), repository), "/srv/other");
    }

    /// Verifies: REQ-CI-34. Technique: fault-injection. Oracle: `cargo
    /// metadata` of the toolchain the driver runs under, of a workspace
    /// planted with the packages it names.
    /// The members are what cargo says of the workspace, and of `fuzz/`
    /// where it is there; where cargo cannot be started, the sweep is told
    /// why.
    #[test]
    fn the_members_are_what_cargo_says_and_its_faults_are_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let planted = |place: &Path, name: &str| {
            std::fs::create_dir_all(place.join("src")).expect("made");
            std::fs::write(place.join("src/lib.rs"), "").expect("written");
            std::fs::write(
                place.join("Cargo.toml"),
                format!(
                    "[workspace]\n\n[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
                ),
            )
            .expect("written");
        };
        planted(directory.path(), "atomos-a");
        let named = |cargo: &Program| members_by(cargo, directory.path());
        assert_eq!(
            named(&Program::cargo()).expect("named"),
            ["atomos-a".to_owned()].into()
        );
        planted(&directory.path().join("fuzz"), "atomos-a-fuzz");
        assert_eq!(
            named(&Program::cargo()).expect("named"),
            ["atomos-a".to_owned(), "atomos-a-fuzz".to_owned()].into()
        );
        assert!(matches!(
            named(&Program::new("atomos-no-such-program")),
            Err(metadata::Error::Asked(_))
        ));
    }
}
