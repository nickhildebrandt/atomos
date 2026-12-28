// SPDX-License-Identifier: Apache-2.0

//! What the kernel counts of a process's work and of its waits, as `/proc`
//! and the unified hierarchy of control groups say it: the reader of
//! those files atomos's programs share, for whatever times a program -- a
//! build's stages, a test's bounds, the bench's runs.
//!
//! - [`stat_field`]: a field of a process's or a thread's `stat`
//!   (`proc_pid_stat(5)`), counted as the manual counts them;
//! - [`Times`]: the processor time a process's threads used, in user and
//!   in system mode, its ended threads among them, and its reaped
//!   children's (fields 14 to 17);
//! - [`Scheduled`]: a thread's `schedstat` (the kernel's
//!   `Documentation/scheduler/sched-stats.rst`): its time on a processor,
//!   its time waiting on a run queue for one, and its turns -- counted
//!   for each thread alone, and gone with the thread -- but for a thread
//!   kept past its end ([`Scheduled::kept_past_its_end`]), whose wait
//!   [`Scheduled::process_waited`] counts on;
//! - [`Thread`]: a thread as a capture names it -- its state, where it
//!   waits in the kernel (`wchan`), and its [`Scheduled`];
//! - [`Pressure`]: the kernel's pressure stall information
//!   (`Documentation/accounting/psi.rst`) of the host or of a control
//!   group: how long at least one task (`some`), or every task (`full`),
//!   waited for a processor, the disks or memory;
//! - [`own_group`]: the group of the unified hierarchy the calling process
//!   is in, whose pressure files are its own.
//!
//! Every reader answers none where the kernel says nothing readable -- a
//! process gone, a kernel built without `CONFIG_SCHED_INFO` or
//! `CONFIG_PSI` -- and its caller says what it could not count.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The unit `/proc` counts a process's times in: a hundredth of a second
/// (`USER_HZ`), on every Linux ABI.
pub const TICK: Duration = Duration::from_millis(10);

/// Where the unified hierarchy of control groups is mounted.
pub const HIERARCHY: &str = "/sys/fs/cgroup";

/// The field of a `stat` that names the state: `R` running or runnable,
/// `S` asleep, `D` asleep and uninterruptible -- a disk's wait among them.
pub const STATE: usize = 3;

/// Field `field` of a `stat` line (`/proc/<pid>/stat`,
/// `/proc/<pid>/task/<tid>/stat`), counted from one as `proc_pid_stat(5)`
/// counts them, from the third on: none where there is none. The
/// command's name, the second, may hold spaces and `)`: the fields are
/// counted from its last `) `.
#[must_use]
pub fn stat_field(stat: &str, field: usize) -> Option<&str> {
    stat.rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(field.checked_sub(STATE)?)
}

/// [`stat_field`] as a number: none where it is none or no number.
#[must_use]
pub fn stat_number(stat: &str, field: usize) -> Option<u64> {
    stat_field(stat, field)?.parse().ok()
}

/// A thread's `stat`, `task/<tid>` under its process's: none where it is
/// not there.
fn read_stat(pid: u32, thread: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{thread}/stat")).ok()
}

/// The processor time a process's threads used, as its `stat` counts it
/// in [`TICK`]s: the scheduler's exact count, scaled into user and system
/// mode. A thread that ended is in it still; a child is in it once it is
/// reaped, and then in its own two fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Times {
    /// In user mode: the program's own code (`utime`, field 14).
    pub user: Duration,
    /// In system mode: the kernel, working for it (`stime`, field 15).
    pub system: Duration,
    /// Its reaped children's in user mode (`cutime`, field 16).
    pub children_user: Duration,
    /// Its reaped children's in system mode (`cstime`, field 17).
    pub children_system: Duration,
}

impl Times {
    /// What a `stat` line says: none where it says not all four.
    #[must_use]
    pub fn said(stat: &str) -> Option<Self> {
        let ticks = |field| {
            let count = stat_number(stat, field)?;
            Some(Duration::from_millis(count.checked_mul(10)?))
        };
        Some(Self {
            user: ticks(14)?,
            system: ticks(15)?,
            children_user: ticks(16)?,
            children_system: ticks(17)?,
        })
    }

    /// The calling process's, now.
    #[must_use]
    pub fn own() -> Option<Self> {
        Self::said(&std::fs::read_to_string("/proc/self/stat").ok()?)
    }

    /// Its own threads' time on a processor, user and system together: its
    /// children's not among it.
    #[must_use]
    pub fn processor(&self) -> Duration {
        self.user.saturating_add(self.system)
    }

    /// Its reaped children's time on a processor, user and system
    /// together.
    #[must_use]
    pub fn children(&self) -> Duration {
        self.children_user.saturating_add(self.children_system)
    }

    /// The processor time of the programs the process `process` ran: those
    /// it reaped, and every one still under it, each with those it reaped
    /// -- each program's time counted once, wherever it is when asked, as
    /// a program's time moves into its parent's once its parent reaps it.
    /// None where the process itself is gone.
    #[must_use]
    pub fn of_programs(process: u32) -> Option<Duration> {
        let own = Self::said(&std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?)?;
        let mut programs = own.children();
        let mut next = children_of(process);
        while let Some(program) = next.pop() {
            next.extend(children_of(program));
            let times = std::fs::read_to_string(format!("/proc/{program}/stat"))
                .ok()
                .and_then(|stat| Self::said(&stat))
                .unwrap_or_default();
            programs = programs
                .saturating_add(times.processor())
                .saturating_add(times.children());
        }
        Some(programs)
    }

    /// What was spent from `before` to these: each of the four, never less
    /// than nothing.
    #[must_use]
    pub fn since(&self, before: &Self) -> Self {
        Self {
            user: self.user.saturating_sub(before.user),
            system: self.system.saturating_sub(before.system),
            children_user: self.children_user.saturating_sub(before.children_user),
            children_system: self.children_system.saturating_sub(before.children_system),
        }
    }
}

/// The children of the process `process`, through every one of its
/// threads (`/proc/<pid>/task/<tid>/children`): none where it is gone.
#[must_use]
pub fn children_of(process: u32) -> Vec<u32> {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{process}/task")) else {
        return Vec::new();
    };
    threads
        .filter_map(Result::ok)
        .filter_map(|thread| std::fs::read_to_string(thread.path().join("children")).ok())
        .flat_map(|children| {
            children
                .split_ascii_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect()
}

/// What the kernel counts of one thread's scheduling, as its `schedstat`
/// says it (`sched-stats.rst` names its three fields): kept with the
/// thread, and gone with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Scheduled {
    /// Its time on a processor.
    pub ran: Duration,
    /// Its time waiting on a run queue for one, each wait added when it
    /// ends.
    pub waited: Duration,
    /// How many times it was given a processor.
    pub turns: u64,
}

impl Scheduled {
    /// What a `schedstat` line says, in nanoseconds but the turns: none
    /// where it says not all three.
    #[must_use]
    pub fn said(schedstat: &str) -> Option<Self> {
        let mut fields = schedstat.split_whitespace();
        let mut next = || fields.next()?.parse::<u64>().ok();
        Some(Self {
            ran: Duration::from_nanos(next()?),
            waited: Duration::from_nanos(next()?),
            turns: next()?,
        })
    }

    /// The calling thread's, now: whole for it, as the kernel adds a wait
    /// the moment the thread is given its processor.
    #[must_use]
    pub fn calling_thread() -> Option<Self> {
        Self::said(&std::fs::read_to_string("/proc/thread-self/schedstat").ok()?)
    }

    /// Each thread's of the process `pid`, by its ID: none where the
    /// process is gone. A thread that ended between the listing and its
    /// reading, or whose counts say nothing readable, is not among them.
    #[must_use]
    pub fn threads_of(pid: u32) -> BTreeMap<u32, Self> {
        Self::listed(&format!("/proc/{pid}/task"))
    }

    /// Each thread's of the calling process, as [`Scheduled::threads_of`].
    #[must_use]
    pub fn own_threads() -> BTreeMap<u32, Self> {
        Self::listed("/proc/self/task")
    }

    /// The thread `thread`'s of the calling process, now: none where it
    /// has ended.
    #[must_use]
    pub fn own_thread(thread: u32) -> Option<Self> {
        Self::said(&std::fs::read_to_string(format!("/proc/self/task/{thread}/schedstat")).ok()?)
    }

    /// Each thread's listed in the `task` directory `task`.
    fn listed(task: &str) -> BTreeMap<u32, Self> {
        threads(task)
            .filter_map(|(id, path)| {
                let schedstat = std::fs::read_to_string(path.join("schedstat")).ok()?;
                Some((id, Self::said(&schedstat)?))
            })
            .collect()
    }

    /// What was counted from `before` to these: each count, never less
    /// than nothing.
    #[must_use]
    pub fn since(self, before: Self) -> Self {
        Self {
            ran: self.ran.saturating_sub(before.ran),
            waited: self.waited.saturating_sub(before.waited),
            turns: self.turns.saturating_sub(before.turns),
        }
    }

    /// Whether these are a later look at the thread `before` was of: no
    /// count lower.
    #[must_use]
    pub fn follows(self, before: Self) -> bool {
        self.ran >= before.ran && self.waited >= before.waited && self.turns >= before.turns
    }

    /// Whether the thread was given a processor, or ran on longer, since
    /// `before`.
    #[must_use]
    pub fn moved_since(self, before: Self) -> bool {
        self.ran != before.ran || self.turns != before.turns
    }

    /// Keep the calling thread's wait for a processor counted in
    /// [`Scheduled::process_waited`] after the thread ends, when the kernel
    /// drops its counts: once a thread, whatever times it is called. A
    /// thread's local value whose drop, as the thread ends, adds the
    /// thread's wait to the process's ended threads'.
    pub fn kept_past_its_end() {
        KEPT.with(|_| ());
    }

    /// What the calling process's threads waited for a processor so far:
    /// each living thread's count, and those of the threads that ended
    /// after [`Scheduled::kept_past_its_end`] -- a thread that ended
    /// without it is counted only while it lived. None where the kernel
    /// keeps no count.
    #[must_use]
    pub fn process_waited() -> Option<Duration> {
        // Held while the threads are listed: a thread that ends meanwhile
        // waits to add its count, and is either listed or added, never
        // both and never neither.
        let mut ended = ended();
        let living = Self::own_threads();
        // An ended thread's ID listed no more is counted for good.
        ended.reported.retain(|id| living.contains_key(id));
        let waited = living
            .iter()
            .filter(|(id, _)| !ended.reported.contains(id))
            .map(|(_, counts)| counts.waited)
            .fold(ended.waited, Duration::saturating_add);
        (!living.is_empty()).then_some(waited)
    }
}

/// The threads of the calling process that ended after
/// [`Scheduled::kept_past_its_end`]: what they waited for a processor, and
/// the IDs of those the kernel may still list for a moment, whose counts
/// are in `waited` already.
struct Ended {
    waited: Duration,
    reported: BTreeSet<u32>,
}

/// The calling process's [`Ended`].
static ENDED: Mutex<Ended> = Mutex::new(Ended {
    waited: Duration::ZERO,
    reported: BTreeSet::new(),
});

/// [`ENDED`], held: a panic while it was held left counts that are whole.
fn ended() -> MutexGuard<'static, Ended> {
    ENDED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The calling thread's ID: `/proc/thread-self` names `<pid>/task/<tid>`.
fn calling_thread_id() -> Option<u32> {
    std::fs::read_link("/proc/thread-self")
        .ok()
        .as_deref()
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
        .and_then(|name| name.parse().ok())
}

/// A thread kept past its end: its ID, taken as it began.
struct Kept(Option<u32>);

impl Kept {
    /// The calling thread's: an ID an ended thread had is this one's now,
    /// counted while it lives.
    fn began() -> Self {
        let id = calling_thread_id();
        ended().reported.retain(|reported| Some(*reported) != id);
        Self(id)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        let waited = Scheduled::calling_thread().map_or(Duration::ZERO, |own| own.waited);
        let mut ended = ended();
        ended.waited = ended.waited.saturating_add(waited);
        ended.reported.extend(self.0);
    }
}

thread_local! {
    /// The calling thread, kept past its end once asked.
    static KEPT: Kept = Kept::began();
}

/// The threads listed in a `task` directory, each by its ID and its
/// directory.
fn threads(task: &str) -> impl Iterator<Item = (u32, PathBuf)> {
    std::fs::read_dir(task)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|thread| Some((thread.file_name().to_str()?.parse().ok()?, thread.path())))
}

/// One thread of a process, as a capture names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    /// Its ID.
    pub id: u32,
    /// Its state, as its `stat` says it ([`STATE`]).
    pub state: String,
    /// The kernel's function it sleeps in (`wchan`): none where it runs,
    /// or the kernel does not say.
    pub waiting_in: Option<String>,
    /// What the kernel counts of its scheduling.
    pub scheduled: Option<Scheduled>,
}

impl Thread {
    /// Every thread of the process `pid`, in the order of their IDs: none
    /// where it is gone, and a thread that ended while it was read left
    /// out.
    #[must_use]
    pub fn all_of(pid: u32) -> Vec<Self> {
        let mut all: Vec<Self> = threads(&format!("/proc/{pid}/task"))
            .filter_map(|(id, path)| {
                let stat = std::fs::read_to_string(path.join("stat")).ok()?;
                let waiting_in = std::fs::read_to_string(path.join("wchan"))
                    .ok()
                    .map(|channel| channel.trim().to_owned())
                    .filter(|channel| !channel.is_empty() && channel != "0");
                Some(Self {
                    id,
                    state: stat_field(&stat, STATE)?.to_owned(),
                    waiting_in,
                    scheduled: std::fs::read_to_string(path.join("schedstat"))
                        .ok()
                        .and_then(|schedstat| Scheduled::said(&schedstat)),
                })
            })
            .collect();
        all.sort_by_key(|thread| thread.id);
        all
    }

    /// The state of the thread `thread` of the process `pid`, as its `stat`
    /// says it: none where it is gone.
    #[must_use]
    pub fn state_of(pid: u32, thread: u32) -> Option<String> {
        stat_field(&read_stat(pid, thread)?, STATE).map(str::to_owned)
    }
}

impl std::fmt::Display for Thread {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "thread {} in state {}", self.id, self.state)?;
        if let Some(channel) = &self.waiting_in {
            write!(formatter, ", waiting in {channel}")?;
        }
        if let Some(scheduled) = &self.scheduled {
            let (ran, waited) = (scheduled.ran.as_secs_f64(), scheduled.waited.as_secs_f64());
            let said = format!(", {ran:.2} s on a processor, {waited:.2} s waiting for one");
            formatter.write_str(&said)?;
        }
        Ok(())
    }
}

/// What a resource's pressure is: how long tasks waited for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resource {
    /// The processors: runnable tasks waiting for one.
    Processor,
    /// The disks: tasks waiting for input and output.
    Disk,
    /// Memory: tasks waiting while it was reclaimed, compacted or read
    /// back from swap for them.
    Memory,
}

impl Resource {
    /// All three, in this order.
    pub const ALL: [Self; 3] = [Self::Processor, Self::Disk, Self::Memory];

    /// Its file in a control group's directory.
    #[must_use]
    pub fn in_group(self) -> &'static str {
        match self {
            Self::Processor => "cpu.pressure",
            Self::Disk => "io.pressure",
            Self::Memory => "memory.pressure",
        }
    }
}

/// How long tasks waited for a resource, as one line of a pressure file
/// says it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stall {
    /// The share of the last ten seconds, in per cent.
    pub ten: f64,
    /// The share of the last sixty seconds, in per cent.
    pub sixty: f64,
    /// The share of the last three hundred seconds, in per cent.
    pub three_hundred: f64,
    /// All of it since the kernel began to count.
    pub total: Duration,
}

impl Stall {
    /// A line's fields after its word: none where one of the four is
    /// missing or no number.
    fn said(fields: &str) -> Option<Self> {
        let field = |name: &str| {
            fields
                .split_whitespace()
                .find_map(|field| field.strip_prefix(name)?.strip_prefix('='))
        };
        let share = |name: &str| field(name)?.parse::<f64>().ok();
        Some(Self {
            ten: share("avg10")?,
            sixty: share("avg60")?,
            three_hundred: share("avg300")?,
            total: Duration::from_micros(field("total")?.parse().ok()?),
        })
    }
}

impl std::fmt::Display for Stall {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:.2} % of the last 10 s, {:.2} % of the last 60 s",
            self.ten, self.sixty
        )
    }
}

/// A pressure file: how long at least one task waited (`some`), and how
/// long every task did at once (`full`), which the processors of a host
/// do not say.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pressure {
    /// At least one task.
    pub some: Stall,
    /// Every task at once, where the file says it.
    pub full: Option<Stall>,
}

impl Pressure {
    /// What a pressure file says: none where it has no readable `some`
    /// line.
    #[must_use]
    pub fn said(file: &str) -> Option<Self> {
        let line = |word: &str| {
            file.lines()
                .find_map(|line| line.strip_prefix(word)?.strip_prefix(' '))
        };
        Some(Self {
            some: Stall::said(line("some")?)?,
            full: line("full").and_then(Stall::said),
        })
    }

    /// The pressure file at `path`: none where it cannot be read.
    #[must_use]
    pub fn read(path: &Path) -> Option<Self> {
        Self::said(&std::fs::read_to_string(path).ok()?)
    }

    /// `resource`'s of the group at `group`, a directory of the unified
    /// hierarchy.
    #[must_use]
    pub fn of_group(group: &Path, resource: Resource) -> Option<Self> {
        Self::read(&group.join(resource.in_group()))
    }
}

/// The group of the unified hierarchy mounted at `hierarchy` that a
/// process's `cgroup` file, `listed`, names (`0::/path`).
#[must_use]
pub fn group_listed(hierarchy: &Path, listed: &str) -> Option<PathBuf> {
    listed
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|group| hierarchy.join(group.trim_start_matches('/')))
}

/// The calling process's own group, as `/proc/self/cgroup` names it under
/// [`HIERARCHY`]: none where it cannot be read.
#[must_use]
pub fn own_group() -> Option<PathBuf> {
    group_listed(
        Path::new(HIERARCHY),
        &std::fs::read_to_string("/proc/self/cgroup").ok()?,
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        Pressure, Resource, STATE, Scheduled, Stall, Thread, Times, group_listed, stat_field,
        stat_number,
    };

    /// A `stat` line whose command's name holds `) ` and spaces, field
    /// `n` saying `n` but where `set` says otherwise.
    fn stat(set: &[(usize, &str)]) -> String {
        let fields: Vec<String> = (3..=52)
            .map(|field| {
                set.iter()
                    .find(|(at, _)| *at == field)
                    .map_or_else(|| field.to_string(), |(_, value)| (*value).to_owned())
            })
            .collect();
        format!("4711 (a (b) c) {}\n", fields.join(" "))
    }

    #[test]
    fn a_stat_s_fields_are_counted_from_the_name_s_last_parenthesis() {
        let line = stat(&[(STATE, "D")]);
        assert_eq!(stat_field(&line, STATE), Some("D"));
        assert_eq!(stat_number(&line, 5), Some(5));
        assert_eq!(stat_number(&line, 52), Some(52));
        assert_eq!(stat_number(&line, STATE), None, "a state is no number");
        assert_eq!(stat_field(&line, 2), None, "the name is not counted");
        assert_eq!(stat_field(&line, 53), None);
        assert_eq!(stat_field("no name", 5), None);
    }

    #[test]
    fn a_process_s_times_are_its_four_fields_in_hundredths() {
        let line = stat(&[(14, "250"), (15, "75"), (16, "3"), (17, "0")]);
        let times = Times::said(&line).expect("all four");
        assert_eq!(
            times,
            Times {
                user: Duration::from_millis(2500),
                system: Duration::from_millis(750),
                children_user: Duration::from_millis(30),
                children_system: Duration::ZERO,
            }
        );
        assert_eq!(times.processor(), Duration::from_millis(3250));
        let later =
            Times::said(&stat(&[(14, "300"), (15, "75"), (16, "3"), (17, "1")])).expect("all four");
        assert_eq!(
            later.since(&times),
            Times {
                user: Duration::from_millis(500),
                system: Duration::ZERO,
                children_user: Duration::ZERO,
                children_system: Duration::from_millis(10),
            }
        );
        // Never less than nothing, read the wrong way round.
        assert_eq!(times.since(&later).user, Duration::ZERO);
        assert_eq!(Times::said(&stat(&[(15, "many")])), None);
        assert_eq!(Times::said("4711 (short) S 1 2"), None);
    }

    #[test]
    fn the_calling_process_s_times_grow_with_its_work() {
        // Technique: work on this thread -- beside whatever the other
        // tests of the process do -- until the kernel has counted two more
        // ticks. Oracle: the count only grows, and grows by work.
        let before = Times::own().expect("the kernel says them");
        let started = std::time::Instant::now();
        let mut spun = 0_u64;
        while Times::own().expect("said").processor() < before.processor() + super::TICK * 2 {
            spun = spun.wrapping_add(std::hint::black_box(1));
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "half a minute of work and no two ticks counted"
            );
        }
        std::hint::black_box(spun);
        let after = Times::own().expect("said");
        assert!(after.user >= before.user && after.system >= before.system);
    }

    #[test]
    fn a_schedstat_says_its_three_fields() {
        let said = Scheduled::said("1250000000 6080000000 812\n").expect("all three");
        assert_eq!(
            said,
            Scheduled {
                ran: Duration::from_millis(1250),
                waited: Duration::from_millis(6080),
                turns: 812,
            }
        );
        for unreadable in ["", "1250000000", "1 2", "1250000000 many 812"] {
            assert_eq!(Scheduled::said(unreadable), None, "{unreadable:?}");
        }
        let later = Scheduled { turns: 813, ..said };
        assert!(later.follows(said));
        assert!(later.moved_since(said));
        assert!(!said.follows(later));
        assert!(!said.moved_since(said));
        assert_eq!(
            later.since(said),
            Scheduled {
                ran: Duration::ZERO,
                waited: Duration::ZERO,
                turns: 1,
            }
        );
        assert_eq!(said.since(later).turns, 0, "never less than nothing");
    }

    #[test]
    fn the_calling_process_s_threads_are_each_counted() {
        let own = Scheduled::calling_thread().expect("the kernel keeps schedstat");
        let threads = Scheduled::own_threads();
        // The process's first thread, whose id is the process's, outlives
        // every test; the others come and go as the tests run.
        let first = std::process::id();
        assert!(threads.contains_key(&first), "{threads:?}");
        assert!(Scheduled::threads_of(first).contains_key(&first));
        // Given a processor once at least: to read this. Its time on it the
        // kernel adds as it is taken off, and may not have yet.
        assert!(own.turns > 0, "{own:?}");
        assert!(
            Scheduled::threads_of(u32::MAX).is_empty(),
            "no such process"
        );
        // This thread's, read by its ID, follows what it read of itself
        // before; a thread that is not there has none.
        let id = super::calling_thread_id().expect("/proc/thread-self names it");
        let again = Scheduled::own_thread(id).expect("this thread's");
        assert!(again.follows(own), "{again:?} after {own:?}");
        assert_eq!(Scheduled::own_thread(u32::MAX), None, "no such thread");
    }

    #[test]
    fn the_programs_of_a_process_are_counted_and_a_gone_one_s_are_none() {
        // Technique: partition -- this process, which has children of
        // other tests' or none, and a process that is not there. Oracle:
        // proc(5) -- a gone process has no stat and no children; this
        // process's programs at least its reaped children's.
        let own = Times::own().expect("its times");
        let programs = Times::of_programs(std::process::id()).expect("this process's");
        assert!(programs >= own.children(), "{programs:?} {own:?}");
        assert_eq!(Times::of_programs(u32::MAX), None);
        assert_eq!(super::children_of(u32::MAX), Vec::<u32>::new());
    }

    #[test]
    fn a_program_still_running_is_one_of_the_process_s_children_and_counted() {
        // Technique: a child of this process, started and still running.
        // Oracle: proc(5) -- it is listed among the children of the thread
        // that started it, and the programs' time holds the process's reaped
        // children's at least, its own counted beside them.
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let process = std::process::id();
        assert!(
            super::children_of(process).contains(&child.id()),
            "{} among {:?}",
            child.id(),
            super::children_of(process)
        );
        let own = Times::own().expect("its times");
        let programs = Times::of_programs(process).expect("this process's");
        assert!(programs >= own.children(), "{programs:?} {own:?}");
        child.kill().expect("killed");
        child.wait().expect("reaped");
    }

    #[test]
    fn a_thread_kept_past_its_end_leaves_its_wait_with_the_process() {
        // Technique: a thread asks to be kept twice, gives up its processor
        // a thousand times and ends; the process's ledger of ended threads
        // before and after. Oracle: the ledger grew by at least the
        // thread's last own count, and the thread is either listed no more
        // or known as reported -- never counted twice by
        // `process_waited`, which other tests may call meanwhile.
        let before = super::ended().waited;
        let (id, own) = std::thread::spawn(|| {
            Scheduled::kept_past_its_end();
            Scheduled::kept_past_its_end();
            for _ in 0..1000 {
                std::thread::yield_now();
            }
            (super::calling_thread_id(), Scheduled::calling_thread())
        })
        .join()
        .expect("the thread ended");
        let own = own.expect("the kernel keeps schedstat");
        let after = super::ended().waited;
        assert!(
            after >= before.saturating_add(own.waited),
            "{after:?} {before:?} {own:?}"
        );
        let id = id.expect("/proc/thread-self names the thread");
        assert!(
            !Scheduled::own_threads().contains_key(&id) || super::ended().reported.contains(&id),
            "thread {id} neither gone nor reported"
        );
        assert!(Scheduled::process_waited().is_some_and(|waited| waited >= own.waited));
    }

    #[test]
    fn a_thread_is_captured_with_its_state_and_where_it_waits() {
        let (parked, stop) = std::sync::mpsc::channel::<()>();
        let (told, started) = std::sync::mpsc::channel();
        let sleeper = std::thread::spawn(move || {
            let id = std::fs::read_link("/proc/thread-self")
                .ok()
                .and_then(|path| path.file_name()?.to_str()?.parse::<u32>().ok());
            told.send(id).expect("told");
            let _ = stop.recv();
        });
        let id = started.recv().expect("its ID").expect("its ID readable");
        let pid = std::process::id();
        // Asleep on its channel: `S` once it waits, which it does as soon as
        // it has said its ID.
        let looked = std::time::Instant::now();
        let captured = std::iter::repeat_with(|| {
            std::thread::yield_now();
            Thread::all_of(pid)
                .into_iter()
                .find(|thread| thread.id == id && thread.state == "S")
        })
        .take_while(|_| looked.elapsed() < Duration::from_secs(30))
        .flatten()
        .next()
        .expect("the thread never slept");
        assert_eq!(Thread::state_of(pid, id).as_deref(), Some("S"));
        assert!(captured.scheduled.is_some());
        let said = captured.to_string();
        assert!(
            said.starts_with(&format!("thread {id} in state S")),
            "{said}"
        );
        drop(parked);
        sleeper.join().expect("ended");
        assert!(Thread::all_of(u32::MAX).is_empty(), "no such process");
        assert_eq!(Thread::state_of(u32::MAX, id), None);
        assert_eq!(
            Thread {
                id: 7,
                state: "D".to_owned(),
                waiting_in: Some("do_renameat2".to_owned()),
                scheduled: Some(Scheduled {
                    ran: Duration::from_millis(10),
                    waited: Duration::from_millis(2500),
                    turns: 3,
                }),
            }
            .to_string(),
            "thread 7 in state D, waiting in do_renameat2, 0.01 s on a processor, 2.50 s \
             waiting for one"
        );
        // A thread whose counts went with it says its state alone.
        assert_eq!(
            Thread {
                id: 8,
                state: "R".to_owned(),
                waiting_in: None,
                scheduled: None,
            }
            .to_string(),
            "thread 8 in state R"
        );
    }

    /// A pressure file as the kernel writes one.
    const PRESSED: &str = "some avg10=72.40 avg60=65.00 avg300=20.00 total=123456\n\
                           full avg10=10.00 avg60=9.00 avg300=1.00 total=4567\n";

    #[test]
    fn a_pressure_file_says_some_and_full() {
        assert_eq!(
            Pressure::said(PRESSED),
            Some(Pressure {
                some: Stall {
                    ten: 72.4,
                    sixty: 65.0,
                    three_hundred: 20.0,
                    total: Duration::from_micros(123_456),
                },
                full: Some(Stall {
                    ten: 10.0,
                    sixty: 9.0,
                    three_hundred: 1.0,
                    total: Duration::from_micros(4567),
                }),
            })
        );
        assert_eq!(
            Pressure::said(PRESSED).map(|pressure| pressure.some.to_string()),
            Some("72.40 % of the last 10 s, 65.00 % of the last 60 s".to_owned())
        );
        // The host's processors say no `full`.
        let host =
            Pressure::said("some avg10=1.00 avg60=0.50 avg300=0.10 total=9\n").expect("its some");
        assert_eq!(host.full, None);
        // No `some`, an average that is no number, one missing, no total.
        for unreadable in [
            "full avg10=1.00 avg60=1.00 avg300=1.00 total=1\n",
            "some avg10=many avg60=1.00 avg300=1.00 total=1\n",
            "some avg10=1.00 avg300=1.00 total=1\n",
            "some avg10=1.00 avg60=1.00 avg300=1.00\n",
            "somewhere avg10=1.00 avg60=1.00 avg300=1.00 total=1\n",
            "",
        ] {
            assert_eq!(Pressure::said(unreadable), None, "{unreadable:?}");
        }
    }

    #[test]
    fn a_resource_names_its_file_of_a_group_s() {
        let named: Vec<&str> = Resource::ALL
            .iter()
            .map(|resource| resource.in_group())
            .collect();
        assert_eq!(named, ["cpu.pressure", "io.pressure", "memory.pressure"]);
        let group = tempfile::tempdir().expect("a group's stand-in");
        std::fs::write(group.path().join("io.pressure"), PRESSED).expect("written");
        assert_eq!(
            Pressure::of_group(group.path(), Resource::Disk).map(|pressure| pressure.some.total),
            Some(Duration::from_micros(123_456))
        );
        assert_eq!(Pressure::of_group(group.path(), Resource::Memory), None);
        assert_eq!(Pressure::read(Path::new("/nowhere/cpu.pressure")), None);
    }

    #[test]
    fn a_group_is_the_unified_hierarchy_s_line_of_a_cgroup_file() {
        assert_eq!(
            group_listed(Path::new("/sys/fs/cgroup"), "0::/user.slice/run-7.scope\n"),
            Some(PathBuf::from("/sys/fs/cgroup/user.slice/run-7.scope"))
        );
        assert_eq!(
            group_listed(Path::new("/h"), "1:name=systemd:/x\n0::/\n"),
            Some(PathBuf::from("/h/"))
        );
        assert_eq!(group_listed(Path::new("/h"), "1:cpu:/x\n"), None);
        assert!(super::own_group().is_some_and(|group| group.starts_with(super::HIERARCHY)));
    }
}
