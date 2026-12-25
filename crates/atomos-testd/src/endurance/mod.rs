// SPDX-License-Identifier: Apache-2.0

//! The long run's resources (Q-266, roadmap M0.138; docs/boot/testd.md,
//! "Asked on its line"): told `sample`, the daemon samples what the machine
//! holds every [`EVERY`] of its own clock, in a thread of its own; told
//! `endured`, it stops, judges each resource by its slope
//! ([`atomos_test_world::endurance`]) and says each judgement and a summary.
//!
//! What is sampled, each a level and the ceiling it is exhausted at:
//!
//! - **the machine**: its memory in use (`MemTotal` less `MemAvailable`)
//!   against `MemTotal`, and its tasks (`/proc/loadavg`) against the lower
//!   of `threads-max` and `pid_max` -- each less what the test's own slice
//!   holds, which a test lays over the machine apart from what it runs;
//! - **every unit and scope** of the control-group hierarchy but the
//!   test's: the memory it cannot give back (`memory.current` less the page
//!   cache it may drop and its reclaimable slab, `memory.stat`) against the
//!   lowest `memory.max` of it and the slices above it, its tasks
//!   (`pids.current`) against the lowest `pids.max` so -- where none is set,
//!   against what the machine has left besides; and the descriptors of its
//!   process nearest its own open-file limit, against that limit;
//! - **the journal**, in `/var/log/journal` and `/run/log/journal`: the
//!   bytes its files take, against journald's share of their file system,
//!   as journald itself last said it (its usage message, `MAX_USE`);
//! - **every writable file system**, once each -- a ZFS pool once, its
//!   mounted datasets together: what of its capacity is not free now, so
//!   that whatever takes its room counts, a pool's snapshots and unmounted
//!   datasets too, against that capacity -- what an unprivileged writer
//!   could reach at its first sample -- and its inodes, where it counts
//!   them, against their count; the journal's bytes and its share are
//!   taken out of the file system that holds it, the journal being held to
//!   its share apart.
//!
//! The machine's open files are not sampled: systemd sets the kernel's
//! `file-max` to 2^63 - 1, which nothing exhausts; what a leak of
//! descriptors exhausts is its own process's limit.
//!
//! The samples are kept in the daemon's memory, never said while it
//! samples: the daemon's output goes to the journal too, which would grow
//! with every line it sampled.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use atomos_test_world::TEST_SLICE;
use atomos_test_world::answer::PREFIX;
use atomos_test_world::endurance::{EVERY, Endured, Resource, Sample, Subject, Summary};

use crate::asked;

/// Every resource's samples, by what it is and whose.
pub(crate) type Series = BTreeMap<(Resource, Subject), Vec<Sample>>;

/// journald's message of its journals' use (`SD_MESSAGE_JOURNAL_USAGE`):
/// each journal's path, and the share of its file system it may take.
const JOURNAL_USAGE: &str = "ec387f577b844b8fa948f33cad9a75e6";

/// How long reading journald's messages of its share is given.
const READING: Duration = Duration::from_secs(30);

/// Where the kernel says what is sampled: the machine's own places, or a
/// test's.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    /// The processes' file system, `/proc`.
    pub(crate) proc: PathBuf,
    /// The kernel's mount table of this process's namespace.
    pub(crate) mounts: PathBuf,
    /// The control-group hierarchy's root, `/sys/fs/cgroup`.
    pub(crate) groups: PathBuf,
    /// journald's directories, each with the share it may take of its file
    /// system, where journald said one.
    pub(crate) journals: Vec<(PathBuf, Option<u64>)>,
}

impl Places {
    /// The machine's own, with the shares journald last said of its
    /// journals.
    pub(crate) fn machine() -> Self {
        let said = crate::journal::read_whole(
            &[
                "journalctl",
                "--output=json",
                "--no-pager",
                &format!("MESSAGE_ID={JOURNAL_USAGE}"),
            ],
            READING,
            crate::journal::PAUSE,
        )
        .map_or_else(|_| String::new(), |ran| ran.printed);
        Self {
            proc: PathBuf::from("/proc"),
            mounts: PathBuf::from(atomos_mounts::MOUNTINFO),
            groups: PathBuf::from("/sys/fs/cgroup"),
            journals: journals(&shares(&said)),
        }
    }
}

/// journald's two directories, the persistent and the volatile, each with
/// the shares `shares` says of the journals in it together, where it says
/// any.
fn journals(shares: &BTreeMap<PathBuf, u64>) -> Vec<(PathBuf, Option<u64>)> {
    ["/var/log/journal", "/run/log/journal"]
        .into_iter()
        .map(PathBuf::from)
        .map(|directory| {
            let share = shares
                .iter()
                .filter(|(path, _)| path.starts_with(&directory))
                .map(|(_, share)| *share)
                .reduce(u64::saturating_add);
            (directory, share)
        })
        .collect()
}

/// The share of its file system each journal may take, by its path, as
/// journald's usage messages in `said` -- `journalctl --output=json`'s
/// lines -- say it last.
fn shares(said: &str) -> BTreeMap<PathBuf, u64> {
    said.lines()
        .filter_map(|line| atomos_json::from_str::<atomos_json::Value>(line).ok())
        .filter_map(|entry| {
            let path = entry.get("JOURNAL_PATH")?.as_str()?;
            let share = number(entry.get("MAX_USE")?.as_str()?)?;
            Some((PathBuf::from(path), share))
        })
        .collect()
}

/// The sampling as it runs.
#[derive(Debug)]
pub(crate) struct Sampling {
    /// What tells its thread to stop.
    stop: Sender<()>,
    /// Its thread, which hands back what it sampled.
    thread: std::thread::JoinHandle<Series>,
}

/// Sample `places` every [`EVERY`], from now, in a thread of its own; or
/// why the thread could not be started.
pub(crate) fn begin(places: Places) -> Result<Sampling, String> {
    let (stop, stopped) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("sampling".to_owned())
        .spawn(move || {
            let mut capacities = Capacities::new();
            sampled(&stopped, EVERY, |at, series| {
                taken(&places, at, series, &mut capacities);
            })
        });
    begun(stop, spawned)
}

/// The sampling told to stop by `stop`, in the thread `spawned` -- or why
/// there is none: the thread the kernel would not start.
fn begun(
    stop: Sender<()>,
    spawned: Result<std::thread::JoinHandle<Series>, std::io::Error>,
) -> Result<Sampling, String> {
    match spawned {
        Ok(thread) => Ok(Sampling { stop, thread }),
        Err(error) => Err(format!(
            "no thread to sample in: {}",
            atomos_error::said(&error)
        )),
    }
}

/// What the daemon serves its line by: `sample` and `endured` answered
/// here, by the one sampling they share, each line said on its output, the
/// machine's own places sampled; every other command handed to `answer`.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn serving(answer: impl FnMut(asked::Command)) -> impl FnMut(asked::Command) {
    served(Places::machine, |line| println!("{line}"), answer)
}

/// [`serving`]: `places` sampled, each line said by `say`.
fn served(
    places: impl Fn() -> Places,
    mut say: impl FnMut(&str),
    mut answer: impl FnMut(asked::Command),
) -> impl FnMut(asked::Command) {
    let mut sampling = None;
    move |command| match command {
        asked::Command::Sample => say(&told_to_sample(&mut sampling, &places)),
        asked::Command::Endured => {
            for line in told_endured(&mut sampling) {
                say(&line);
            }
        }
        other => answer(other),
    }
}

/// What the daemon says when told `sample`: that it samples from now, or
/// that it did already, or why it cannot -- `TESTD sampling every 600 s`,
/// or after a tab why not.
fn told_to_sample(sampling: &mut Option<Sampling>, places: impl FnOnce() -> Places) -> String {
    let begun = match sampling {
        Some(_) => Err("it samples already".to_owned()),
        None => begin(places()).map(|begun| *sampling = Some(begun)),
    };
    match begun {
        Ok(()) => format!("{PREFIX}sampling every {} s", EVERY.as_secs()),
        Err(why) => format!("{PREFIX}sampling\t{why}"),
    }
}

/// What the daemon says when told `endured`: each resource it sampled,
/// judged, and the summary -- the summary alone where it was not sampling,
/// and after why where its sampling ended in a panic.
fn told_endured(sampling: &mut Option<Sampling>) -> Vec<String> {
    let (endured, failed) = match sampling.take().map(ended) {
        None => (Vec::new(), None),
        Some(Ok(endured)) => (endured, None),
        Some(Err(why)) => (Vec::new(), Some(format!("{PREFIX}sampling\t{why}"))),
    };
    failed
        .into_iter()
        .chain(endured.iter().map(Endured::line))
        .chain([Summary::of(&endured).line()])
        .collect()
}

/// Stop `sampling` and judge every resource it sampled; or what its thread
/// said as it ended in a panic.
pub(crate) fn ended(sampling: Sampling) -> Result<Vec<Endured>, String> {
    // A thread that ended already took the receiver with it: nothing to
    // tell it.
    let _ = sampling.stop.send(());
    sampling
        .thread
        .join()
        .map(|series| judged(&series))
        .map_err(|panic| {
            let said = panic
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            format!("the sampling ended in a panic: {said}")
        })
}

/// Each resource of `series` judged by its slope.
pub(crate) fn judged(series: &Series) -> Vec<Endured> {
    series
        .iter()
        .map(|((resource, subject), samples)| Endured::judged(*resource, subject.clone(), samples))
        .collect()
}

/// Take a sample by `take` at once and every `every` after, on the clock
/// of the machine this runs on, until told to stop on `stop` -- each at
/// its fixed time from the first, a sample that ran over its turn taking
/// the next one's: what was taken.
pub(crate) fn sampled(
    stop: &Receiver<()>,
    every: Duration,
    mut take: impl FnMut(Duration, &mut Series),
) -> Series {
    let mut series = Series::new();
    let began = Instant::now();
    loop {
        take(began.elapsed(), &mut series);
        // Until the next turn whose time has not come.
        let wait = match every.as_nanos() {
            0 => Duration::ZERO,
            period => {
                let into = began.elapsed().as_nanos() % period;
                every.saturating_sub(Duration::from_nanos(
                    u64::try_from(into).unwrap_or(u64::MAX),
                ))
            }
        };
        match stop.recv_timeout(wait) {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(()) | Err(RecvTimeoutError::Disconnected) => return series,
        }
    }
}

/// Each room's capacity, by its subject: what it could hold at its first
/// sample, its bytes and what was free.
pub(crate) type Capacities = BTreeMap<Subject, u64>;

/// One sample of everything `places` say, at `at`, added to `series` --
/// each room's level against its capacity in `capacities`, which its first
/// sample sets.
pub(crate) fn taken(
    places: &Places,
    at: Duration,
    series: &mut Series,
    capacities: &mut Capacities,
) {
    let mut add = |resource: Resource, subject: Subject, (level, ceiling): (u64, u64)| {
        series
            .entry((resource, subject))
            .or_default()
            .push(Sample { at, level, ceiling });
    };
    let proc = &places.proc;
    let meminfo = read(&proc.join("meminfo"));
    // The kernel's account of the memory, read by its one parser (§5d
    // rule 28): an account that does not read says nothing of either.
    let account = atomos_syscall_process::meminfo::read(meminfo.as_bytes()).ok();
    let total = account
        .as_ref()
        .and_then(atomos_syscall_process::meminfo::Meminfo::total);
    let available = account
        .as_ref()
        .and_then(|account| account.bytes("MemAvailable"));
    let tasks = all_tasks(&read(&proc.join("loadavg")));
    let task_limit = number(&read(&proc.join("sys/kernel/threads-max")))
        .zip(number(&read(&proc.join("sys/kernel/pid_max"))))
        .map(|(threads, pids)| threads.min(pids));
    let hierarchy = groups(&places.groups);
    let own = hierarchy.own.as_ref();
    if let (Some(total), Some(available)) = (total, available) {
        let test = own.and_then(|own| own.memory).unwrap_or_default();
        let used = total.saturating_sub(available).saturating_sub(test);
        add(Resource::Memory, Subject::machine(), (used, total));
    }
    if let (Some(tasks), Some(limit)) = (tasks, task_limit) {
        let test = own.and_then(|own| own.tasks).unwrap_or_default();
        add(
            Resource::Threads,
            Subject::machine(),
            (tasks.saturating_sub(test), limit),
        );
    }
    for unit in &hierarchy.units {
        let Some(subject) = Subject::new(&unit.name) else {
            continue;
        };
        if let (Some(memory), Some(available)) = (unit.memory, available) {
            let ceiling = unit.memory_max.unwrap_or(memory.saturating_add(available));
            add(Resource::Memory, subject.clone(), (memory, ceiling));
        }
        if let (Some(held), Some(tasks), Some(limit)) = (unit.tasks, tasks, task_limit) {
            let besides = limit.saturating_sub(tasks);
            let ceiling = unit.tasks_max.unwrap_or(held.saturating_add(besides));
            add(Resource::Threads, subject.clone(), (held, ceiling));
        }
        if let Some(nearest) = unit.nearest_its_limit(proc) {
            add(Resource::Descriptors, subject, nearest);
        }
    }
    // Each journal's bytes and share, which the file system holding it is
    // judged without.
    let journals: Vec<(&Path, u64, u64)> = places
        .journals
        .iter()
        .filter_map(|(directory, share)| {
            Some((directory.as_path(), journal_bytes(directory)?, (*share)?))
        })
        .collect();
    for &(directory, held, share) in &journals {
        if let Some(subject) = subject_of(directory) {
            add(Resource::Journal, subject, (held, share));
        }
    }
    let table = atomos_mounts::table_at(&places.mounts).unwrap_or_default();
    for room in rooms(&table) {
        let on_it = journals
            .iter()
            .filter(|(directory, ..)| {
                mounted_at(&table, directory).is_some_and(|point| room.points.contains(point))
            })
            .fold((0_u64, 0_u64), |(held, share), &(_, bytes, its)| {
                (held.saturating_add(bytes), share.saturating_add(its))
            });
        let capacity = *capacities.entry(room.subject.clone()).or_insert(room.reach);
        for (resource, subject, figures) in of_room(room, on_it, capacity) {
            add(resource, subject, figures);
        }
    }
}

/// What `room` is sampled as, of `capacity` -- what it could hold at its
/// first sample -- the journals on it holding `(held, share)`: its level
/// what of its capacity is not free now, without the journals' bytes, so
/// that whatever takes its room counts -- a ZFS pool's snapshots, a volume
/// or a dataset no one mounted, as much as the files of its mounted
/// datasets -- against its capacity less what the journals hold or may
/// take, whichever is more; and its inodes, where it counts them.
fn of_room(
    room: Room,
    (held, share): (u64, u64),
    capacity: u64,
) -> Vec<(Resource, Subject, (u64, u64))> {
    let free = room.reach.saturating_sub(room.bytes);
    let bytes = (
        capacity.saturating_sub(free).saturating_sub(held),
        capacity.saturating_sub(held.max(share)),
    );
    let mut readings = vec![(Resource::Disk, room.subject.clone(), bytes)];
    readings.extend(
        room.inodes
            .map(|inodes| (Resource::Inodes, room.subject, inodes)),
    );
    readings
}

/// What a file holds, or nothing where it cannot be read: a resource the
/// kernel does not say is not sampled.
fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The number a file of one number holds, in decimal digits alone: `max`,
/// `unlimited` or a sign is none.
fn number(said: &str) -> Option<u64> {
    let digits = said.trim();
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The tasks `/proc/loadavg` counts, the number after its slash: every
/// thread of every process (proc(5)).
fn all_tasks(loadavg: &str) -> Option<u64> {
    loadavg
        .split_whitespace()
        .nth(3)?
        .split_once('/')
        .and_then(|(_, all)| number(all))
}

/// The soft limit of open files of the process `pid`, as prlimit(2)
/// reads it: none where it is unlimited, or the process gone.
fn open_file_limit(pid: &str) -> Option<u64> {
    let pid = atomos_syscall_process::process::Pid::from_raw(pid.trim().parse().ok()?)?;
    atomos_syscall_process::limit::limit_of(pid, atomos_syscall_process::limit::Resource::Nofile)
        .ok()?
        .current
}

/// The bytes of a group's memory it cannot give back, from its
/// `memory.current` and its `memory.stat` (the kernel's cgroup-v2
/// interface): less the page cache it may drop -- `file`, but for the
/// `shmem` among it, which no reclaim takes without swap -- and its
/// reclaimable slab. All of it where the statistics say none.
fn unreclaimable(current: u64, stat: &str) -> u64 {
    let field = |name: &str| {
        stat.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .and_then(number)
            .unwrap_or_default()
    };
    let cache = field("file").saturating_sub(field("shmem"));
    current
        .saturating_sub(cache)
        .saturating_sub(field("slab_reclaimable"))
}

/// The lower of two limits, either none where it is not set.
fn lower(one: Option<u64>, other: Option<u64>) -> Option<u64> {
    match (one, other) {
        (Some(one), Some(other)) => Some(one.min(other)),
        (one, other) => one.or(other),
    }
}

/// A unit's or a scope's group, as sampled.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Group {
    /// Its path below the hierarchy's root.
    pub(crate) name: String,
    /// Its directory.
    pub(crate) path: PathBuf,
    /// The memory it cannot give back ([`unreclaimable`]).
    pub(crate) memory: Option<u64>,
    /// The lowest `memory.max` of it and the groups above it, none where
    /// every one is `max`.
    pub(crate) memory_max: Option<u64>,
    /// `pids.current`.
    pub(crate) tasks: Option<u64>,
    /// The lowest `pids.max` so.
    pub(crate) tasks_max: Option<u64>,
}

impl Group {
    /// The group at `path`, `name` below the root, under limits
    /// `(memory, tasks)` its ancestors set.
    fn at(
        path: &Path,
        name: String,
        (memory_above, tasks_above): (Option<u64>, Option<u64>),
    ) -> Self {
        let file = |what: &str| read(&path.join(what));
        Self {
            name,
            path: path.to_owned(),
            memory: number(&file("memory.current"))
                .map(|current| unreclaimable(current, &file("memory.stat"))),
            memory_max: lower(number(&file("memory.max")), memory_above),
            tasks: number(&file("pids.current")),
            tasks_max: lower(number(&file("pids.max")), tasks_above),
        }
    }

    /// The descriptors of its own process nearest its open-file limit, and
    /// that limit: none where no process of it has one.
    fn nearest_its_limit(&self, proc: &Path) -> Option<(u64, u64)> {
        read(&self.path.join("cgroup.procs"))
            .lines()
            .filter_map(|pid| {
                let limit = open_file_limit(pid)?;
                Some((open(proc, pid)?, limit))
            })
            .min_by_key(|&(open, limit)| limit.saturating_sub(open))
    }
}

/// How many descriptors the process `pid` holds open, as `proc` says it.
fn open(proc: &Path, pid: &str) -> Option<u64> {
    let entries = std::fs::read_dir(proc.join(pid).join("fd")).ok()?;
    u64::try_from(entries.count()).ok()
}

/// The directories in `directory`, each with its name, in order.
fn directories(directory: &Path) -> Vec<(PathBuf, String)> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<(PathBuf, String)> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| Some((entry.path(), entry.file_name().into_string().ok()?)))
        .collect();
    found.sort();
    found
}

/// The hierarchy as sampled: every unit's and scope's group but the
/// test's, and the test's own slice.
#[derive(Debug, Default)]
pub(crate) struct Groups {
    /// Each unit's and scope's.
    pub(crate) units: Vec<Group>,
    /// The test's slice, where the hierarchy has it.
    pub(crate) own: Option<Group>,
}

/// The groups below `root`: a unit's or a scope's by the suffix systemd
/// names it by, the test's slice by its name, and nothing below that --
/// each under the lowest limits of the groups above it.
pub(crate) fn groups(root: &Path) -> Groups {
    let mut found = Groups::default();
    let mut pending = vec![(root.to_owned(), String::new(), (None, None))];
    while let Some((directory, name, above)) = pending.pop() {
        for (path, leaf) in directories(&directory) {
            let below = if name.is_empty() {
                leaf.clone()
            } else {
                format!("{name}/{leaf}")
            };
            let group = Group::at(&path, below.clone(), above);
            if leaf == TEST_SLICE {
                found.own = Some(group);
                continue;
            }
            let limits = (group.memory_max, group.tasks_max);
            let kind = Path::new(&leaf).extension();
            if kind.is_some_and(|kind| kind == "service" || kind == "scope") {
                found.units.push(group);
            }
            pending.push((path, below, limits));
        }
    }
    found.units.sort_by(|a, b| a.name.cmp(&b.name));
    found
}

/// The bytes the files below `journal` take on their disk, as the kernel
/// allocated them; none where the directory is not there. What is gone by
/// the time it is read -- a file journald rotated away meanwhile -- holds
/// nothing; a link or anything else that is no file holds nothing of it.
fn journal_bytes(journal: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(journal).ok()?;
    let mut bytes: u64 = 0;
    let mut pending = vec![journal.to_owned()];
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| Some((entry.path(), entry.metadata().ok()?)));
        for (path, status) in entries {
            if status.is_dir() {
                pending.push(path);
            } else if status.is_file() {
                bytes = bytes.saturating_add(status.blocks().saturating_mul(512));
            }
        }
    }
    Some(bytes)
}

/// A path as a subject, one word: each whitespace character in it written
/// as a backslash and its code in three octal digits, as mountinfo writes
/// a space.
fn subject_of(path: &Path) -> Option<Subject> {
    let word: String = path
        .to_str()?
        .chars()
        .map(|c| {
            if c.is_whitespace() {
                format!("\\{:03o}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect();
    Subject::new(&word)
}

/// The room of one file system, or of one ZFS pool, as sampled.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Room {
    /// Its first mount point, or the pool's name.
    pub(crate) subject: Subject,
    /// Where it is mounted, every place of it.
    pub(crate) points: Vec<PathBuf>,
    /// The bytes it holds.
    pub(crate) bytes: u64,
    /// The bytes it may hold: those, and what an unprivileged writer may
    /// still reach.
    pub(crate) reach: u64,
    /// Its inodes in use and its count, where it counts them.
    pub(crate) inodes: Option<(u64, u64)>,
}

/// Where the file system `path` is on is mounted, as `table` says: the
/// deepest mount point above it.
fn mounted_at<'a>(table: &'a [atomos_mounts::Mount], path: &Path) -> Option<&'a PathBuf> {
    table
        .iter()
        .map(|mount| &mount.point)
        .filter(|point| path.starts_with(point))
        .max_by_key(|point| point.components().count())
}

/// Every file system mounted writable in `table`, once each -- another
/// mount of the same device being the same room, and every dataset of a
/// ZFS pool one room, whose free space they share -- with what each
/// holds, as statvfs(3) says it. A file system of no blocks (`proc`,
/// `sysfs`, `cgroup2`) holds nothing to sample.
fn rooms(table: &[atomos_mounts::Mount]) -> Vec<Room> {
    // Each room's key: the pool of a ZFS dataset, the device of any other.
    let mut keyed: BTreeMap<String, Vec<&atomos_mounts::Mount>> = BTreeMap::new();
    let mut order = Vec::new();
    for mount in table
        .iter()
        .filter(|mount| mount.options.iter().any(|option| option == "rw"))
    {
        let key = if mount.kind == "zfs" {
            let source = mount.source.to_string_lossy();
            format!("pool {}", source.split('/').next().unwrap_or_default())
        } else {
            format!("device {}", mount.device)
        };
        if !keyed.contains_key(&key) {
            order.push(key.clone());
        }
        keyed.entry(key).or_default().push(mount);
    }
    order
        .iter()
        .filter_map(|key| {
            let mounts = keyed.get(key)?;
            let first = mounts.first()?;
            let subject = if first.kind == "zfs" {
                Subject::new(key.strip_prefix("pool ")?)?
            } else {
                subject_of(&first.point)?
            };
            let mut devices = std::collections::BTreeSet::new();
            let (mut bytes, mut free, mut used_inodes, mut free_inodes) =
                (0_u64, None, 0_u64, None);
            for mount in mounts {
                let Ok(room) = atomos_syscall::fs::statvfs(mount.point.as_path()) else {
                    continue;
                };
                if room.f_blocks == 0 || !devices.insert(mount.device.clone()) {
                    continue;
                }
                bytes = bytes.saturating_add(
                    room.f_blocks
                        .saturating_sub(room.f_bfree)
                        .saturating_mul(room.f_frsize),
                );
                free = lower(free, Some(room.f_bavail.saturating_mul(room.f_frsize)));
                // A file system that counts no inodes (Btrfs, FAT) says none.
                let counted = (room.f_files > 0)
                    .then_some((room.f_files.saturating_sub(room.f_ffree), room.f_ffree));
                used_inodes = used_inodes.saturating_add(counted.map_or(0, |(used, _)| used));
                free_inodes = lower(free_inodes, counted.map(|(_, free)| free));
            }
            Some(Room {
                subject,
                points: mounts.iter().map(|mount| mount.point.clone()).collect(),
                bytes,
                reach: bytes.saturating_add(free?),
                inodes: free_inodes.map(|free| (used_inodes, used_inodes.saturating_add(free))),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::time::Duration;

    use atomos_test_world::endurance::{EVERY, MACHINE, Resource, Sample, Subject, Verdict};

    use super::{
        Places, Room, Sampling, Series, all_tasks, groups, journals, number, of_room,
        open_file_limit, rooms, shares, unreclaimable,
    };
    use crate::asked::{Command, ReadOut};

    /// A file at `path` below `root`, its directories made.
    fn laid(root: &Path, path: &str, contents: &str) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("its directory");
        std::fs::write(file, contents).expect("the file");
    }

    #[test]
    fn the_kernel_s_counts_are_read_as_proc_5_and_the_cgroup_interface_say_them() {
        // Technique: example and partition of each file's malformed forms.
        // Oracle: proc(5)'s `loadavg`, prlimit(2), and the kernel's
        // cgroup-v2 documentation of `memory.stat`.
        assert_eq!(all_tasks("0.10 0.05 0.01 2/187 4321\n"), Some(187));
        assert_eq!(all_tasks("0.10 0.05 0.01 187 4321\n"), None);
        assert_eq!(all_tasks(""), None);
        let own = atomos_syscall_process::limit::getrlimit(
            atomos_syscall_process::limit::Resource::Nofile,
        )
        .expect("its own limit");
        assert_eq!(
            open_file_limit(&std::process::id().to_string()),
            own.current
        );
        assert_eq!(open_file_limit("0"), None);
        assert_eq!(open_file_limit("a pid"), None);
        for none in ["max\n", "+5", "-1", "", " "] {
            assert_eq!(number(none), None, "{none:?}");
        }
        assert_eq!(number("42\n"), Some(42));
        let stat = "anon 4096\nfile 10000\nshmem 1000\nslab_reclaimable 500\nslab 800\n";
        assert_eq!(unreclaimable(20_000, stat), 20_000 - 9_000 - 500);
        assert_eq!(unreclaimable(20_000, ""), 20_000);
        assert_eq!(unreclaimable(100, stat), 0);
    }

    #[test]
    fn journald_s_share_is_what_its_last_usage_message_of_each_journal_says() {
        // Technique: example -- two messages of one journal, one of
        // another, lines that are no message of it. Oracle: journald's
        // usage message, `JOURNAL_PATH` and `MAX_USE` (systemd's
        // journald-server.c).
        let said = "{\"JOURNAL_PATH\":\"/var/log/journal/ab\",\"MAX_USE\":\"100\"}\n\
                    {\"JOURNAL_PATH\":\"/run/log/journal/ab\",\"MAX_USE\":\"67108864\"}\n\
                    {\"JOURNAL_PATH\":\"/var/log/journal/ab\",\"MAX_USE\":\"4294967296\"}\n\
                    {\"JOURNAL_PATH\":\"/var/log/journal/cd\"}\n\
                    not json\n";
        assert_eq!(
            shares(said).into_iter().collect::<Vec<_>>(),
            [
                (PathBuf::from("/run/log/journal/ab"), 67_108_864),
                (PathBuf::from("/var/log/journal/ab"), 4_294_967_296),
            ]
        );
        // Each directory takes the shares of the journals in it together;
        // one journald said nothing of has none.
        let mut said = shares(said);
        said.insert(PathBuf::from("/run/log/journal/cd"), 1);
        assert_eq!(
            journals(&said),
            [
                (PathBuf::from("/var/log/journal"), Some(4_294_967_296)),
                (PathBuf::from("/run/log/journal"), Some(67_108_865)),
            ]
        );
        assert_eq!(
            journals(&BTreeMap::new()),
            [
                (PathBuf::from("/var/log/journal"), None),
                (PathBuf::from("/run/log/journal"), None),
            ]
        );
    }

    #[test]
    fn a_unit_s_groups_are_found_below_their_slices_under_their_limits_and_the_test_s_apart() {
        // Technique: example over a laid hierarchy. Oracle: systemd's naming
        // of units' and scopes' groups, the test's slice's own name, and
        // the cgroup-v2 rule that a group is held to every limit above it.
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        laid(at, "system.slice/memory.max", "1000000\n");
        laid(at, "system.slice/pids.max", "max\n");
        laid(at, "system.slice/chrony.service/memory.current", "4096\n");
        laid(
            at,
            "system.slice/chrony.service/memory.stat",
            "file 1024\nshmem 0\n",
        );
        laid(at, "system.slice/chrony.service/memory.max", "max\n");
        laid(at, "system.slice/chrony.service/pids.current", "3\n");
        laid(at, "system.slice/chrony.service/pids.max", "100\n");
        laid(at, "init.scope/memory.current", "8192\n");
        laid(
            at,
            "atomos.slice/atomos-test.slice/atomos-testd.service/memory.current",
            "1\n",
        );
        laid(
            at,
            "atomos.slice/atomos-test.slice/memory.current",
            "65536\n",
        );
        let found = groups(at);
        let names: Vec<&str> = found.units.iter().map(|unit| unit.name.as_str()).collect();
        assert_eq!(names, ["init.scope", "system.slice/chrony.service"]);
        let chrony = &found.units[1];
        assert_eq!(
            (
                chrony.memory,
                chrony.memory_max,
                chrony.tasks,
                chrony.tasks_max
            ),
            (Some(3072), Some(1_000_000), Some(3), Some(100))
        );
        let own = found.own.expect("the test's slice");
        assert_eq!(
            (own.name.as_str(), own.memory),
            ("atomos.slice/atomos-test.slice", Some(65_536))
        );
        // A hierarchy that is not there holds no group.
        let none = groups(&at.join("nowhere"));
        assert!(none.units.is_empty() && none.own.is_none(), "{none:?}");
    }

    #[test]
    fn each_writable_file_system_is_one_room_and_a_pool_s_datasets_are_one() {
        // Technique: partition -- read-only, writable, a second mount of a
        // device, two datasets of one pool, a point with a space, a file
        // system of no blocks, a point gone since the table was read.
        // Oracle: statvfs(3) of each, as the test asks it itself.
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().display().to_string();
        for directory in ["a b", "again", "ro", "tank/one", "tank/two"] {
            std::fs::create_dir_all(root.path().join(directory)).expect("a mount point");
        }
        let mountinfo = format!(
            "30 1 0:40 / {at}/a\\040b rw,relatime - ext4 /dev/vdb rw\n\
             31 1 0:40 / {at}/again rw - ext4 /dev/vdb rw\n\
             32 1 0:41 / {at}/ro ro - ext4 /dev/vdc ro\n\
             33 1 0:42 / {at}/tank/one rw - zfs tank/one rw\n\
             34 1 0:43 / {at}/tank/two rw - zfs tank/two rw\n\
             35 1 0:5 / /proc rw - proc proc rw\n\
             36 1 0:44 / {at}/gone rw - ext4 /dev/vdd rw\n"
        );
        let table = atomos_mounts::read(mountinfo.as_bytes()).expect("a table");
        let found = rooms(&table);
        let subjects: Vec<&str> = found.iter().map(|room| room.subject.name()).collect();
        assert_eq!(subjects, [format!("{at}/a\\040b").as_str(), "tank"]);
        // Every place here is one file system, which other tests write to
        // meanwhile: the device mounted twice is asked once, the pool's two
        // datasets each, and what each may reach is the file system's size
        // less the root's reserve, which their writes do not move.
        assert_eq!(found[0].points.len(), 2);
        assert_eq!(found[1].points.len(), 2);
        assert!(found[0].bytes < found[1].bytes, "{found:?}");
        let asked = atomos_syscall::fs::statvfs(root.path()).expect("asked");
        let reach = (asked.f_blocks - asked.f_bfree + asked.f_bavail) * asked.f_frsize;
        assert_eq!(found[0].reach, reach);
    }

    #[test]
    fn a_room_is_sampled_without_its_journals_and_in_inodes_only_where_it_counts_them() {
        // Technique: example and boundary -- a journal holding more than
        // its share, one holding less; a room counting inodes, one not.
        // Oracle: the module's definitions of the disk's level and ceiling.
        let subject = Subject::new("/var").expect("a subject");
        let room = |inodes| Room {
            subject: subject.clone(),
            points: vec![PathBuf::from("/var")],
            bytes: 1000,
            reach: 5000,
            inodes,
        };
        assert_eq!(
            of_room(room(None), (300, 200), 5000),
            [(Resource::Disk, subject.clone(), (700, 4700))]
        );
        assert_eq!(
            of_room(room(Some((5, 50))), (100, 2000), 5000),
            [
                (Resource::Disk, subject.clone(), (900, 3000)),
                (Resource::Inodes, subject.clone(), (5, 50)),
            ]
        );
        // A pool whose snapshots take a gigabyte a sample while its mounted
        // datasets' bytes stay flat: its free room falls, and its level
        // rises by it against what it could hold at first.
        let gib: u64 = 1 << 30;
        let pool = |free: u64| Room {
            subject: subject.clone(),
            points: vec![PathBuf::from("/tank")],
            bytes: 2 * gib,
            reach: 2 * gib + free,
            inodes: None,
        };
        let levels: Vec<(u64, u64)> = [18, 17, 16]
            .into_iter()
            .map(|free| of_room(pool(free * gib), (0, 0), 20 * gib)[0].2)
            .collect();
        assert_eq!(
            levels,
            [
                (2 * gib, 20 * gib),
                (3 * gib, 20 * gib),
                (4 * gib, 20 * gib)
            ]
        );
    }

    #[test]
    fn a_room_s_capacity_is_set_by_its_first_sample() {
        // Requirement (M0.138): what takes a pool's room counts, mounted or
        // not. Technique: state transition -- two samples of one laid
        // machine, the capacity kept between them. Oracle: the capacity the
        // first sample set stays the ceiling's base.
        let root = tempfile::tempdir().expect("a directory");
        let places = machine(root.path(), 1, 1);
        let mut series = Series::new();
        let mut capacities = super::Capacities::new();
        super::taken(&places, Duration::ZERO, &mut series, &mut capacities);
        let disk =
            Subject::new(root.path().join("disk").to_str().expect("a path")).expect("a subject");
        let first = capacities[&disk];
        capacities.insert(disk.clone(), first + 4096);
        super::taken(&places, EVERY, &mut series, &mut capacities);
        let samples = &series[&(Resource::Disk, disk)];
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[1].ceiling, samples[0].ceiling + 4096);
    }

    /// A machine's kernel files, hierarchy, mount table and journal laid
    /// below `root`, its memory in use `used` kibibytes, its unit's `unit`
    /// bytes.
    fn machine(root: &Path, used: u64, unit: u64) -> Places {
        let proc = root.join("proc");
        laid(
            &proc,
            "meminfo",
            &format!(
                "MemTotal: 1000000 kB\nMemAvailable: {} kB\n",
                1_000_000 - used
            ),
        );
        laid(&proc, "loadavg", "0.00 0.00 0.00 1/90 7\n");
        laid(&proc, "sys/kernel/threads-max", "7000\n");
        laid(&proc, "sys/kernel/pid_max", "4194304\n");
        // The test's own process stands for the unit's: its limit is
        // asked of the kernel, its descriptors of the laid directory.
        let pid = std::process::id();
        std::fs::create_dir_all(proc.join(format!("{pid}/fd"))).expect("its descriptors");
        for descriptor in ["0", "1", "2"] {
            laid(&proc, &format!("{pid}/fd/{descriptor}"), "");
        }
        let groups = root.join("groups");
        laid(
            &groups,
            "system.slice/a.service/memory.current",
            &format!("{unit}\n"),
        );
        laid(&groups, "system.slice/a.service/memory.max", "max\n");
        laid(&groups, "system.slice/a.service/pids.current", "2\n");
        laid(&groups, "system.slice/a.service/pids.max", "max\n");
        laid(
            &groups,
            "system.slice/a.service/cgroup.procs",
            &format!("{pid}\n"),
        );
        // A unit whose name is no subject, and one that says nothing: in
        // no series.
        laid(&groups, "system.slice/a b.service/memory.current", "1\n");
        std::fs::create_dir_all(groups.join("system.slice/b.service")).expect("a silent unit");
        laid(
            &groups,
            "atomos.slice/atomos-test.slice/memory.current",
            "1024\n",
        );
        laid(
            &groups,
            "atomos.slice/atomos-test.slice/pids.current",
            "5\n",
        );
        let disk = root.join("disk");
        let journal = disk.join("journal");
        laid(&journal, "id/system.journal", &"x".repeat(10_000));
        // A link in it, which holds nothing of its own; and a journal
        // whose path is no subject, which is judged in nothing.
        std::os::unix::fs::symlink("system.journal", journal.join("id/linked.journal"))
            .expect("a link");
        let unnamed = root.join(std::ffi::OsStr::from_bytes(b"journal\xff"));
        std::fs::create_dir_all(&unnamed).expect("a journal of no name");
        let mounts = root.join("mountinfo");
        std::fs::write(
            &mounts,
            format!("40 1 0:50 / {} rw - ext4 /dev/vdb rw\n", disk.display()),
        )
        .expect("the mount table");
        Places {
            proc,
            mounts,
            groups,
            journals: vec![
                (journal, Some(1 << 30)),
                (root.join("no-journal"), Some(1)),
                (unnamed, Some(1)),
            ],
        }
    }

    #[test]
    fn a_machine_that_says_nothing_is_sampled_in_nothing() {
        // Technique: fault injection -- no kernel file, hierarchy, mount
        // table or journal to read. Oracle: a resource the kernel does not
        // say is not sampled.
        let root = tempfile::tempdir().expect("a directory");
        let nowhere = root.path().join("nowhere");
        let places = Places {
            proc: nowhere.clone(),
            mounts: nowhere.clone(),
            groups: nowhere.clone(),
            journals: vec![(nowhere, None)],
        };
        let mut series = Series::new();
        super::taken(
            &places,
            Duration::ZERO,
            &mut series,
            &mut super::Capacities::new(),
        );
        assert!(series.is_empty(), "{series:?}");
    }

    #[test]
    fn a_sample_takes_the_machine_less_the_test_s_own_and_each_unit_against_what_is_left() {
        // Requirement (M0.138): each machine's memory, descriptors, threads,
        // journal and disk sampled. Technique: example over a laid machine.
        // Oracle: the module's definitions of each level and ceiling.
        let root = tempfile::tempdir().expect("a directory");
        let places = machine(root.path(), 300_000, 50_000);
        let mut series = Series::new();
        super::taken(
            &places,
            Duration::ZERO,
            &mut series,
            &mut super::Capacities::new(),
        );
        let got = |resource: Resource, subject: &str| {
            let samples = &series[&(resource, Subject::new(subject).expect("a subject"))];
            (samples[0].level, samples[0].ceiling)
        };
        assert_eq!(
            got(Resource::Memory, MACHINE),
            (300_000 * 1024 - 1024, 1_000_000 * 1024)
        );
        assert_eq!(got(Resource::Threads, MACHINE), (85, 7000));
        assert_eq!(
            got(Resource::Memory, "system.slice/a.service"),
            (50_000, 50_000 + 700_000 * 1024)
        );
        assert_eq!(
            got(Resource::Threads, "system.slice/a.service"),
            (2, 2 + 6910)
        );
        let limit = atomos_syscall_process::limit::getrlimit(
            atomos_syscall_process::limit::Resource::Nofile,
        )
        .expect("its own limit")
        .current
        .expect("a limit of open files: Linux has no unlimited one");
        assert_eq!(
            got(Resource::Descriptors, "system.slice/a.service"),
            (3, limit)
        );
        let journal = places.journals[0].0.to_str().expect("a path");
        let (held, share) = got(Resource::Journal, journal);
        assert!(held >= 10_000, "{held}");
        assert_eq!(share, 1 << 30);
        // The disk is judged without the journal's bytes, and with its
        // share kept for it.
        let disk = root.path().join("disk");
        let asked = atomos_syscall::fs::statvfs(disk.as_path()).expect("asked");
        // What others write beside it on the file system moves its level;
        // its reach is its size less the root's reserve, which they do not.
        let reach = (asked.f_blocks - asked.f_bfree + asked.f_bavail) * asked.f_frsize;
        let (_, ceiling) = got(Resource::Disk, disk.to_str().expect("a path"));
        assert_eq!(ceiling, reach.saturating_sub(1 << 30));
        let inodes = usize::from(asked.f_files > 0);
        assert_eq!(
            series.len(),
            7 + inodes,
            "{:?}",
            series.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn sampling_takes_its_first_at_once_and_one_each_turn_until_it_is_stopped() {
        // Technique: state transition -- started, turned, stopped. Oracle:
        // a sample at once, the next at each turn, none after the stop.
        let (stop, stopped) = mpsc::channel();
        let mut taken = 0;
        let series = super::sampled(&stopped, Duration::ZERO, |_, series| {
            taken += 1;
            series
                .entry((Resource::Memory, Subject::machine()))
                .or_default()
                .push(Sample {
                    at: Duration::ZERO,
                    level: taken,
                    ceiling: 10,
                });
            if taken == 3 {
                stop.send(()).expect("told to stop");
            }
        });
        assert_eq!(taken, 3);
        assert_eq!(series.values().next().map(Vec::len), Some(3));
        // And a sampling no one can stop any more ends after its first.
        let (stop, stopped) = mpsc::channel::<()>();
        drop(stop);
        let series = super::sampled(&stopped, EVERY, |_, series| {
            series
                .entry((Resource::Disk, Subject::machine()))
                .or_default();
        });
        assert_eq!(series.len(), 1);
    }

    #[test]
    fn told_to_sample_twice_it_says_it_samples_already_and_told_endured_it_stops() {
        // Requirement (docs/boot/testd.md, `sample` and `endured`).
        // Technique: state transition -- idle, sampling, told again, ended,
        // ended again. Oracle: the specification's lines.
        let root = tempfile::tempdir().expect("a directory");
        let places = machine(root.path(), 1, 1);
        let mut sampling = None;
        assert_eq!(
            super::told_to_sample(&mut sampling, || places.clone()),
            "TESTD sampling every 600 s"
        );
        assert_eq!(
            super::told_to_sample(&mut sampling, || places.clone()),
            "TESTD sampling\tit samples already"
        );
        let said = super::told_endured(&mut sampling);
        assert!(sampling.is_none());
        // One sample of each resource, too few to judge any.
        assert!(said.len() >= 9, "{said:?}");
        assert_eq!(
            said.last(),
            Some(&format!(
                "TESTD endured summary 0 last, 0 exhausts, {} unjudged",
                said.len() - 1
            ))
        );
        assert_eq!(
            super::told_endured(&mut sampling),
            ["TESTD endured summary 0 last, 0 exhausts, 0 unjudged"]
        );
    }

    #[test]
    fn a_sampling_that_ended_in_a_panic_says_so_and_judges_nothing() {
        // Technique: fault injection -- the sampling thread panics. Oracle:
        // the specification: why, and the summary of nothing.
        let (stop, _stopped) = mpsc::channel();
        let thread = std::thread::spawn(|| -> Series { panic!("a sample that broke") });
        let mut sampling = Some(Sampling { stop, thread });
        assert_eq!(
            super::told_endured(&mut sampling),
            [
                "TESTD sampling\tthe sampling ended in a panic: a sample that broke",
                "TESTD endured summary 0 last, 0 exhausts, 0 unjudged",
            ]
        );
        // A panic's words formatted, and a panic of no words.
        let broken = |payload: Box<dyn std::any::Any + Send>| {
            let (stop, _stopped) = mpsc::channel();
            let thread =
                std::thread::spawn(move || -> Series { std::panic::resume_unwind(payload) });
            super::ended(Sampling { stop, thread })
        };
        assert_eq!(
            broken(Box::new(format!("sample {}", 7))),
            Err("the sampling ended in a panic: sample 7".to_owned())
        );
        assert_eq!(
            broken(Box::new(7_u8)),
            Err("the sampling ended in a panic: ".to_owned())
        );
    }

    #[test]
    fn a_sampling_the_kernel_starts_no_thread_for_says_why() {
        // Technique: fault injection -- the thread refused. Oracle: the
        // specification's line of why.
        let (stop, _stopped) = mpsc::channel();
        let refused = super::begun(stop, Err(std::io::Error::from_raw_os_error(11)));
        let why = refused.expect_err("no sampling");
        assert!(why.starts_with("no thread to sample in: "), "{why}");
    }

    #[test]
    fn sample_and_endured_are_answered_by_the_sampling_and_every_other_command_handed_on() {
        // Requirement (docs/boot/testd.md, `sample` and `endured`).
        // Technique: state transition over the commands. Oracle: the
        // specification's lines, and every other command answered as
        // before.
        let root = tempfile::tempdir().expect("a directory");
        let places = machine(root.path(), 1, 1);
        let mut said = Vec::new();
        let mut handed = Vec::new();
        {
            let mut serve = super::served(
                || places.clone(),
                |line| said.push(line.to_owned()),
                |command| handed.push(command),
            );
            serve(Command::Sample);
            serve(Command::Round);
            serve(Command::Endured);
            serve(Command::ReadOut(ReadOut::Tracked));
        }
        assert_eq!(handed, [Command::Round, Command::ReadOut(ReadOut::Tracked)]);
        assert_eq!(
            said.first().map(String::as_str),
            Some("TESTD sampling every 600 s")
        );
        assert!(
            said.last()
                .is_some_and(|line| line.starts_with("TESTD endured summary 0 last, 0 exhausts, ")),
            "{said:?}"
        );
    }

    #[test]
    fn the_daemon_samples_the_machine_it_runs_on_and_journald_s_two_journals() {
        // Requirement (M0.138): the machine's own resources sampled.
        // Technique: example on the machine the test runs on. Oracle: the
        // kernel's places, journald's two directories, and a sampling begun
        // and ended through the daemon's own serving.
        let places = Places::machine();
        assert_eq!(
            (places.proc.as_path(), places.groups.as_path()),
            (Path::new("/proc"), Path::new("/sys/fs/cgroup"))
        );
        let journals: Vec<&Path> = places
            .journals
            .iter()
            .map(|(directory, _)| directory.as_path())
            .collect();
        assert_eq!(
            journals,
            [Path::new("/var/log/journal"), Path::new("/run/log/journal")]
        );
        let mut handed = Vec::new();
        {
            let mut serve = super::serving(|command| handed.push(command));
            serve(Command::Sample);
            serve(Command::Endured);
            serve(Command::Full);
        }
        assert_eq!(handed, [Command::Full]);
    }

    #[test]
    fn a_sampling_begun_and_ended_judges_the_machine_and_says_too_few_samples_of_it() {
        // Requirement: told `sample` and `endured`, the daemon judges what it
        // sampled. Technique: state transition through the thread. Oracle:
        // one sample is fewer than a slope is judged from, which fails the
        // machine's own.
        let root = tempfile::tempdir().expect("a directory");
        let sampling = super::begin(machine(root.path(), 1, 1)).expect("begun");
        let endured = super::ended(sampling).expect("judged");
        let memory = endured
            .iter()
            .find(|endured| {
                endured.resource == Resource::Memory && endured.subject == Subject::machine()
            })
            .expect("the machine's memory");
        assert_eq!(memory.verdict, Verdict::Unjudged);
        assert!(memory.fails());
    }
}
