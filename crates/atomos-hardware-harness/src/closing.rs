// SPDX-License-Identifier: Apache-2.0

//! A lid's closing split into its phases by the kernel's own trace of it
//! (roadmap M22.466; decision 0263, amended 2026-12-26), so that a slow
//! closing says where its time went the first time it happens: one closing
//! of fourteen on the test laptop took 943 ms where the others took 51 to
//! 82, and nothing recorded could say why (the lidfreeze study,
//! 2026-12-26). The recorder records the closing in an instance of its own
//! ([`Span::Closing`](crate::resume::recorder::Span::Closing)).
//!
//! logind answers a closed lid by starting `systemd-suspend.service`;
//! PID 1 starts systemd-sleep, which asks PID 1 to freeze the person's
//! slice ([`USER_SLICE`]) -- every member's `cgroup.freeze` written, the
//! slice's own last -- waits until it is frozen, and writes the sleep to
//! the kernel. The phases follow each other without a gap, from the lid to
//! the kernel's sleep, so that together they are the closing the trace
//! measured:
//!
//! | Phase | Ends at | What it holds |
//! | --- | --- | --- |
//! | `exec` | systemd-sleep's `execve` (`sched_process_exec`) | logind's answer, PID 1's job, the service's start |
//! | `request` | PID 1's first freeze of a control group under the person's slice (`cgroup_freeze`) | systemd-sleep's start and its call to PID 1 |
//! | `freeze` | the slice frozen (`cgroup_notify_frozen`, `val=1`) | PID 1's writes, and every task of the person's stopping on its way back to user space |
//! | `entry` | the sleep entered (`suspend_enter` begun) | PID 1's answer and systemd-sleep's write of the sleep |
//!
//! The first three are the closing's own, the system's and the desktop's
//! (`closed-to-frozen`, [`Split::own`]). After the entry the kernel's own
//! steps follow, up to the machine's suspend (`machine_suspend` begun,
//! [`Suspend`]): it syncs the file systems (`sync_filesystems`, where
//! `sync_on_suspend` is on, as atomos keeps it), freezes the processes and
//! suspends the devices. The phases and that span together are the time
//! from the lid to the machine's suspend, which holds `closed-to-sleep` --
//! the lid to the harness's last look, before its own freeze -- and the
//! steps after it. The sync is the disk's and the person's own writes',
//! and is measured apart ([`Synced`]): the test laptop's slow closings of
//! 2026-12-26 were all of it, a sync of 0.25 to 0.87 s against one of a few
//! milliseconds.
//!
//! The sleep's entry is the first after the lid, and each step of the
//! phases the first after the one before it, before the entry; a freeze
//! counts only where PID 1 wrote it: a user's manager freezes groups it was
//! delegated, an app's for one, and that is no step of the sleep. The lid
//! closed by the wall clock, and is put on the trace's boot clock by the
//! recorder's first mark, as the resume's alarm is; a lid before that mark
//! lies outside the trace. A step the trace does not hold is named, and a
//! phase is never guessed: where the phases lack a step -- a sleep that
//! freezes no session, its `SYSTEMD_SLEEP_FREEZE_USER_SESSIONS` off, writes
//! no freeze -- the sleep from its entry on is measured all the same.
//!
//! Beside the phases a split names when PID 1 wrote the slice's own freeze
//! -- its last write: the `freeze` phase up to it is PID 1 writing, after
//! it the tasks stopping -- the last control group to freeze and the task
//! in which the kernel said it frozen -- the one that froze last in it, or
//! the writer where none was left to wait for -- and the tasks in that
//! group that went into an uninterruptible sleep from the lid to the slice
//! frozen, the most often first, at most [`MOST_SLEEPERS`]: the cgroup
//! freezer wakes only an interruptible sleep, so such a task holds its
//! group's freeze until the wait ends, and one that went into it before
//! the freeze began holds it all the same. Each is said with the kernel
//! stack of its last such sleep, a frame the kernel could not name said as
//! an address, not by it.
//!
//! **What the record says of a task and a group.** A task by its program's
//! name only where the program is the image's ([`IMAGE`], not
//! [`LOCAL`]) and seen from the
//! machine's own root and mount namespace ([`MACHINE_MOUNTS`]), not a
//! container's or a `chroot`'s: the system's and the desktop's
//! programs. Another is said as a program of the person's own, by its
//! process alone; one that has ended since as one that could not be named.
//! The task's own name, which a script's or a thread's own code chooses,
//! is not said. A control group by each unit of its path only where the
//! unit is the image's ([`UNITS`]) or one systemd or logind names by a
//! number (`user-1000.slice`, `session-c1.scope`, `init.scope`); another
//! is said as a unit of the person's own. No command line and no window's
//! title is read.

use std::fmt::{self, Write as _};
use std::path::Path;

use crate::machine::Machine;
use crate::pace::microseconds;
use crate::record::{Measure, Unit};
use crate::resume::milliseconds;
use crate::resume::recorder::SLEEP_PROGRAM;
use crate::resume::trace::{self, Event, Kind, Trace};

/// The person's slice, which systemd-sleep has frozen before the sleep.
pub const USER_SLICE: &str = "/user.slice";

/// The process that writes a unit's freeze: the service manager.
pub const SERVICE_MANAGER: u32 = 1;

/// Where the image's programs lie: a task running one is named.
pub const IMAGE: &str = "/usr/";

/// Where under [`IMAGE`] programs lie that are not the image's but the
/// machine's own: a task running one is not named.
pub const LOCAL: &str = "/usr/local/";

/// The machine's own mount namespace: PID 1's.
pub const MACHINE_MOUNTS: &str = "/proc/1/ns/mnt";

/// The kernel's step that syncs the file systems before the processes'
/// freeze.
pub const SYNC: &str = "sync_filesystems";

/// Where the image's units lie: a group of one is named.
pub const UNITS: [&str; 2] = ["/usr/lib/systemd/system", "/usr/lib/systemd/user"];

/// How many of the tasks that slept uninterruptibly a split names.
pub const MOST_SLEEPERS: usize = 3;

/// How many frames of a sleeper's stack are said, after the scheduler's
/// own.
pub const FRAMES: usize = 6;

/// The scheduler's entries, which every wait goes through to its switch:
/// a stack is said from the frame after the first of them it holds,
/// `schedule` before `__schedule`, so that the tracing's own frames and the
/// scheduler's, whichever the kernel's unwinder left in, say nothing.
const SCHEDULER: [&str; 2] = ["schedule", "__schedule"];

/// What the kernel had not yet written to the disks, as `/proc/meminfo`
/// says: its fields, in kB.
pub const UNWRITTEN: [&str; 2] = ["Dirty", "Writeback"];

/// Where the kernel says its memory's use.
pub const MEMINFO: &str = "/proc/meminfo";

atomos_error::error! {
    /// Why what the kernel had not yet written was not read.
    #[derive(Debug)]
    pub enum Unread {
        /// `/proc/meminfo` could not be read.
        #[error(transparent)]
        Machine(#[from] crate::machine::Error),
        /// It holds no field the harness reads, in kB.
        #[error("{MEMINFO} holds no {0} in kB")]
        Missing(&'static str),
    }
}

/// What the kernel has not yet written to the disks on `machine`, in
/// bytes: its dirty pages and those being written ([`UNWRITTEN`]). A slow
/// sync of the file systems after a sleep's entry is theirs.
///
/// # Errors
///
/// [`Unread`] where `/proc/meminfo` could not be read or holds no field
/// as the kernel writes it.
pub fn unwritten(machine: &Machine) -> Result<[u64; 2], Unread> {
    let text = machine.text(MEMINFO)?;
    let mut values = [0; 2];
    for (value, field) in values.iter_mut().zip(UNWRITTEN) {
        let kib = text
            .lines()
            .find_map(|line| {
                let rest = line.strip_prefix(field)?.strip_prefix(':')?;
                rest.trim().strip_suffix(" kB")?.parse::<u64>().ok()
            })
            .ok_or(Unread::Missing(field))?;
        *value = kib.saturating_mul(1_024);
    }
    Ok(values)
}

/// A phase of a closing, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// From the lid to systemd-sleep's start.
    Exec,
    /// On to PID 1's first freeze of a control group under the person's
    /// slice.
    Request,
    /// On to the person's slice frozen.
    Freeze,
    /// On to the sleep's entry.
    Entry,
}

impl Phase {
    /// Every phase, in the order of a closing.
    pub const ALL: [Self; 4] = [Self::Exec, Self::Request, Self::Freeze, Self::Entry];

    /// The word the record writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Request => "request",
            Self::Freeze => "freeze",
            Self::Entry => "entry",
        }
    }
}

/// The last control group to freeze in a closing's freeze.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Last {
    /// The control group, from the hierarchy's root.
    pub path: String,
    /// When it froze, in nanoseconds after the freeze's first write.
    pub after: i64,
    /// The thread id of the task in which the kernel said it frozen.
    pub pid: u32,
}

/// A task that went into an uninterruptible sleep in a closing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sleeper {
    /// Its thread id.
    pub pid: u32,
    /// How many times it went into such a sleep.
    pub sleeps: u32,
    /// When it last did, in nanoseconds after the freeze's first write:
    /// below zero where that was before it.
    pub last: i64,
    /// The kernel stack of that last sleep, innermost first.
    pub stack: Vec<String>,
}

/// The kernel's sync of the file systems after the sleep's entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Synced {
    /// It took this many nanoseconds.
    Took(i64),
    /// The trace holds none: the kernel syncs none where `sync_on_suspend`
    /// is off.
    Unsynced,
    /// It began, and the trace holds no end of it.
    Unended,
}

/// The sleep from its entry to the machine's suspend: the kernel's own
/// steps after the closing, measured whether or not the closing's phases
/// are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suspend {
    /// From `suspend_enter` begun to `machine_suspend` begun, in
    /// nanoseconds -- the file systems' sync, the processes' freeze, the
    /// devices' suspend -- or none where the trace holds no
    /// `machine_suspend` after the entry.
    pub to_machine: Option<i64>,
    /// The file systems' sync within it.
    pub synced: Synced,
}

/// The closing's four phases, from the lid to the sleep's entry, and who
/// held its freeze.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    /// Each phase's length in nanoseconds, in [`Phase::ALL`]'s order. The
    /// first is measured from the wall clock and carries its tie to the
    /// boot clock, a few microseconds.
    pub phases: [i64; 4],
    /// When PID 1 wrote the slice's own freeze, its last write, in
    /// nanoseconds after its first.
    pub slice_written: i64,
    /// The last control group to freeze: the person's slice itself where
    /// nothing under it froze in the freeze.
    pub last: Last,
    /// Every task that went into an uninterruptible sleep from the lid to
    /// the slice frozen, those that did so most often first.
    pub sleepers: Vec<Sleeper>,
}

/// A closing split: its phases where the trace holds every step of them,
/// and the sleep after its entry all the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closing {
    /// The four phases, or the step the trace lacks for them.
    pub phases: Result<Split, Unsplit>,
    /// From the sleep's entry on.
    pub suspend: Suspend,
}

atomos_error::error! {
    /// Why a closing was not split.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unsplit {
        /// The trace does not read.
        #[error("its trace does not read")]
        Unread(#[source] trace::Error),
        /// The trace lost events.
        #[error("its trace lost {0} events")]
        Lost(u64),
        /// The trace holds no mark of the wall clock.
        #[error("its trace holds no mark of the wall clock")]
        Unmarked,
        /// The lid closed before the trace's first mark: the trace holds no
        /// closing.
        #[error("its trace began after the lid closed")]
        Uncovered,
        /// The trace holds no step the split needs.
        #[error("its trace holds no {0} after the lid closed")]
        Missing(&'static str),
    }
}

/// The closing in the trace `text`, as tracefs wrote it out, split as
/// [`split`] splits it.
///
/// # Errors
///
/// [`Unsplit::Unread`] for a trace that does not read, and those of
/// [`split`].
pub fn recorded(text: &str, closed: i64) -> Result<Closing, Unsplit> {
    split(&trace::read(text).map_err(Unsplit::Unread)?, closed)
}

/// The closing in `trace` split, the lid closed at `closed` on the wall
/// clock, in nanoseconds since the epoch: the sleep from its entry on, and
/// the phases before it where the trace holds each of their steps.
///
/// # Errors
///
/// [`Unsplit`] for a trace that lost events, holds no mark of the wall
/// clock, began after the lid closed or holds no entry of the sleep after
/// it.
pub fn split(trace: &Trace, closed: i64) -> Result<Closing, Unsplit> {
    let lost = trace.lost();
    if lost > 0 {
        return Err(Unsplit::Lost(lost));
    }
    let events = &trace.events;
    let (marked, wall) = events
        .iter()
        .find_map(|event| match event.kind {
            Kind::Wall(wall) => Some((event.time_ns, wall)),
            _ => None,
        })
        .ok_or(Unsplit::Unmarked)?;
    // Every time of the trace lies within 2^59 ns of the clock's start, so
    // a lid not before the first mark keeps every phase in range.
    let lid = closed.saturating_sub(wall.saturating_sub(marked));
    if lid < marked {
        return Err(Unsplit::Uncovered);
    }
    let after_lid = events.partition_point(|event| event.time_ns < lid);
    let entered = first(
        events,
        after_lid,
        events.len(),
        &step("suspend_enter", true),
    )
    .ok_or(Unsplit::Missing("begin of suspend_enter"))?;
    Ok(Closing {
        phases: phases(events, lid, after_lid, entered),
        suspend: suspend(events, entered),
    })
}

/// The first of `events` from `from` until `until` that is `wanted`.
fn first(
    events: &[Event],
    from: usize,
    until: usize,
    wanted: &dyn Fn(&Kind) -> bool,
) -> Option<usize> {
    (from..until).find(|&index| wanted(&events[index].kind))
}

/// Whether an event is the sleep's step `name` begun, or ended.
fn step(name: &'static str, begun: bool) -> impl Fn(&Kind) -> bool {
    move |kind| matches!(kind, Kind::Step { step, begun: edge, .. } if step == name && *edge == begun)
}

/// The closing's phases in `events`, from the `lid` -- the first event
/// after it at `after_lid` -- to the sleep's entry at `entered`.
fn phases(events: &[Event], lid: i64, after_lid: usize, entered: usize) -> Result<Split, Unsplit> {
    let started = first(events, after_lid, entered, &|kind| {
        matches!(kind, Kind::Exec { program } if program.rsplit('/').next() == Some(SLEEP_PROGRAM))
    })
    .ok_or(Unsplit::Missing("start of systemd-sleep before suspend_enter"))?;
    let written = first(events, started, entered, &|kind| {
        matches!(kind, Kind::Freeze { path, pid: SERVICE_MANAGER } if under(path, USER_SLICE))
    })
    .ok_or(Unsplit::Missing(
        "freeze PID 1 wrote under /user.slice before suspend_enter",
    ))?;
    let time = |index: usize| events[index].time_ns;
    let since = time(written);
    let (frozen, slice) = (written..entered)
        .find_map(|index| {
            frozen_group(&events[index], since)
                .filter(|group| group.path == USER_SLICE)
                .map(|group| (index, group))
        })
        .ok_or(Unsplit::Missing("/user.slice frozen before suspend_enter"))?;
    let slice_written = first(
        events,
        written,
        frozen,
        &|kind| matches!(kind, Kind::Freeze { path, pid: SERVICE_MANAGER } if path == USER_SLICE),
    )
    .ok_or(Unsplit::Missing(
        "freeze of /user.slice itself before it froze",
    ))?;
    let points = [lid, time(started), since, time(frozen), time(entered)];
    let mut phases = [0; 4];
    for (phase, pair) in phases.iter_mut().zip(points.windows(2)) {
        *phase = pair[1] - pair[0];
    }
    Ok(Split {
        phases,
        slice_written: time(slice_written) - since,
        last: last(&events[written..frozen], since, slice),
        sleepers: sleepers(&events[after_lid..=frozen], since),
    })
}

/// The sleep in `events` from its entry at `entered` to the machine's
/// suspend, and the file systems' sync within it.
fn suspend(events: &[Event], entered: usize) -> Suspend {
    let machine = first(
        events,
        entered,
        events.len(),
        &step("machine_suspend", true),
    );
    let until = machine.unwrap_or(events.len());
    let synced =
        first(events, entered, until, &step(SYNC, true)).map_or(Synced::Unsynced, |began| {
            first(events, began, until, &step(SYNC, false)).map_or(Synced::Unended, |ended| {
                Synced::Took(events[ended].time_ns - events[began].time_ns)
            })
        });
    Suspend {
        to_machine: machine.map(|machine| events[machine].time_ns - events[entered].time_ns),
        synced,
    }
}

/// Whether `path` is `group` or lies under it.
fn under(path: &str, group: &str) -> bool {
    path.strip_prefix(group)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The control group `event` says frozen, `since` the freeze's first
/// write; none where it says none frozen.
fn frozen_group(event: &Event, since: i64) -> Option<Last> {
    match &event.kind {
        Kind::Frozen {
            path,
            frozen: true,
            pid,
            ..
        } => Some(Last {
            path: path.clone(),
            after: event.time_ns - since,
            pid: *pid,
        }),
        _ => None,
    }
}

/// The last control group to freeze in `window`, the freeze from its first
/// write up to the person's slice frozen, said by `slice`: the latest
/// frozen under the slice that the kernel did not say frozen only because
/// a member froze -- an ancestor said in the same task right after its
/// member, with nothing of that task's between, as the kernel says each
/// ancestor its last member's freeze completes -- or the slice itself
/// where nothing under it froze in the window.
fn last(window: &[Event], since: i64, slice: Last) -> Last {
    let completed_by_a_member = |index: usize, group: &Last| {
        window[..index]
            .iter()
            .rev()
            .filter(|event| task_of(&event.kind) == Some(group.pid))
            .map_while(|event| frozen_group(event, since))
            .any(|before| before.path != group.path && under(&before.path, &group.path))
    };
    (0..window.len())
        .rev()
        .filter_map(|index| {
            frozen_group(&window[index], since)
                .filter(|group| under(&group.path, USER_SLICE))
                .map(|group| (index, group))
        })
        .find(|(index, group)| !completed_by_a_member(*index, group))
        .map_or(slice, |(_, group)| group)
}

/// The thread id of the task an event of the closing's happened in, where
/// it says one.
fn task_of(kind: &Kind) -> Option<u32> {
    match kind {
        Kind::Freeze { pid, .. } | Kind::Frozen { pid, .. } | Kind::Uninterruptible { pid, .. } => {
            Some(*pid)
        }
        _ => None,
    }
}

/// The tasks that went into an uninterruptible sleep in `window`, those
/// that did so most often first, and by their thread id where as often.
fn sleepers(window: &[Event], since: i64) -> Vec<Sleeper> {
    let mut sleepers: Vec<Sleeper> = Vec::new();
    for event in window {
        let Kind::Uninterruptible { pid, stack, .. } = &event.kind else {
            continue;
        };
        let at = event.time_ns - since;
        match sleepers.iter_mut().find(|sleeper| sleeper.pid == *pid) {
            Some(sleeper) => {
                sleeper.sleeps += 1;
                sleeper.last = at;
                sleeper.stack.clone_from(stack);
            }
            None => sleepers.push(Sleeper {
                pid: *pid,
                sleeps: 1,
                last: at,
                stack: stack.clone(),
            }),
        }
    }
    sleepers.sort_by(|one, other| {
        other
            .sleeps
            .cmp(&one.sleeps)
            .then_with(|| one.pid.cmp(&other.pid))
    });
    sleepers
}

impl Closing {
    /// The closing's measures, each named after `prefix`: every phase where
    /// they were split, the sleep from its entry to the machine's suspend
    /// (`<prefix>-suspend`) and the file systems' sync (`<prefix>-sync`)
    /// where the trace holds them.
    #[must_use]
    pub fn measures(&self, prefix: &str) -> Vec<Measure> {
        let measure = |name: &str, length: i64| {
            Measure::new(
                &format!("{prefix}-{name}"),
                microseconds(length),
                Unit::Microseconds,
            )
        };
        let phases = self.phases.iter().flat_map(|split| {
            Phase::ALL
                .into_iter()
                .zip(split.phases)
                .map(|(phase, length)| measure(phase.word(), length))
        });
        let synced = match self.suspend.synced {
            Synced::Took(length) => Some(measure("sync", length)),
            Synced::Unsynced | Synced::Unended => None,
        };
        phases
            .chain(
                self.suspend
                    .to_machine
                    .map(|length| measure("suspend", length)),
            )
            .chain(synced)
            .collect()
    }

    /// The closing said for `machine`'s record: its phases or why they were
    /// not split, the sleep from its entry to the machine's suspend with the
    /// file systems' sync in it, the whole from the lid to the machine's
    /// suspend where both are known, and who held the freeze.
    #[must_use]
    pub fn said(&self, machine: &Machine) -> String {
        let suspend = &self.suspend;
        let synced = match suspend.synced {
            Synced::Took(length) => format!(
                "the kernel's sync of the file systems {}",
                milliseconds(length)
            ),
            Synced::Unsynced => "no sync of the file systems recorded".to_owned(),
            Synced::Unended => {
                "the kernel's sync of the file systems begun, its end not recorded".to_owned()
            }
        };
        let sleep = suspend.to_machine.map_or_else(
            || format!("no machine_suspend recorded after suspend_enter, {synced} after it"),
            |length| {
                format!(
                    "suspend {} from suspend_enter to machine_suspend, {synced} in it",
                    milliseconds(length)
                )
            },
        );
        match (&self.phases, suspend.to_machine) {
            (Ok(split), Some(length)) => format!(
                "{}; {sleep}; {} from the lid to machine_suspend; {}",
                split.phases_said(),
                milliseconds(split.whole() + length),
                split.held(machine)
            ),
            (Ok(split), None) => {
                format!("{}; {sleep}; {}", split.phases_said(), split.held(machine))
            }
            (Err(unsplit), _) => format!(
                "its phases were not split: {}; {sleep}",
                atomos_error::said(unsplit)
            ),
        }
    }
}

impl Split {
    /// The closing's own part, from the lid to the person's slice frozen,
    /// in nanoseconds: the phases before the sleep's entry.
    #[must_use]
    pub fn own(&self) -> i64 {
        self.phases[..3].iter().sum()
    }

    /// The closing, from the lid to the sleep's entry, in nanoseconds: the
    /// phases together.
    #[must_use]
    pub fn whole(&self) -> i64 {
        self.phases.iter().sum()
    }

    /// The phases said, with their whole and the closing's own part.
    fn phases_said(&self) -> String {
        let phases: Vec<String> = Phase::ALL
            .into_iter()
            .zip(self.phases)
            .map(|(phase, length)| format!("{} {}", phase.word(), milliseconds(length)))
            .collect();
        format!(
            "{}, {} from the lid to suspend_enter, {} of it the closing's own to the slice frozen",
            phases.join(", "),
            milliseconds(self.whole()),
            milliseconds(self.own())
        )
    }

    /// Who held the freeze, said for `machine`'s record, each task and
    /// group as the record may say it; who slept in the last control group
    /// to freeze is found by the group each task is in now, after the
    /// resume, or by being the task that froze it last.
    fn held(&self, machine: &Machine) -> String {
        let mut said = format!(
            "PID 1 wrote the slice's own freeze {} after its first; the last control group to \
             freeze was {}, {} after the first write, its last task {}",
            milliseconds(self.slice_written),
            group_said(machine, &self.last.path),
            milliseconds(self.last.after),
            named(machine, self.last.pid)
        );
        let within: Vec<&Sleeper> = self
            .sleepers
            .iter()
            .filter(|sleeper| {
                sleeper.pid == self.last.pid
                    || group_of(machine, sleeper.pid).is_some_and(|group| group == self.last.path)
            })
            .collect();
        if within.is_empty() {
            said.push_str(
                "; in it no task went into an uninterruptible sleep from the lid to the slice frozen",
            );
            return said;
        }
        let named_sleepers: Vec<String> = within
            .iter()
            .take(MOST_SLEEPERS)
            .map(|sleeper| {
                format!(
                    "{} {}, the last {} the first write, {}",
                    named(machine, sleeper.pid),
                    times(sleeper.sleeps),
                    relative(sleeper.last),
                    Frames(&sleeper.stack)
                )
            })
            .collect();
        let _ = write!(
            said,
            "; in it {} went into an uninterruptible sleep from the lid to the slice frozen: {}",
            tasks(within.len()),
            named_sleepers.join("; ")
        );
        if within.len() > MOST_SLEEPERS {
            let _ = write!(said, "; {} more", within.len() - MOST_SLEEPERS);
        }
        said
    }
}

/// A sleeper's stack, said after the scheduler's own frames
/// ([`SCHEDULER`]).
struct Frames<'a>(&'a [String]);

impl fmt::Display for Frames<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stack = self.0;
        if stack.is_empty() {
            return formatter.write_str("its stack not recorded");
        }
        let from = SCHEDULER
            .iter()
            .find_map(|entry| stack.iter().position(|frame| frame == entry))
            .map_or(0, |entry| entry + 1);
        // A frame the kernel could not name is its address, which says
        // where the kernel lies in memory: said as an address, not by it.
        let shown: Vec<&str> = stack[from..]
            .iter()
            .map(|frame| {
                if frame == "0" || frame.starts_with("0x") {
                    "(an address)"
                } else {
                    frame.as_str()
                }
            })
            .take(FRAMES)
            .collect();
        if shown.is_empty() {
            return formatter.write_str("its stack holds the scheduler's frames alone");
        }
        write!(formatter, "its stack innermost first: {}", shown.join(", "))
    }
}

/// The task `pid` said as the record may say it: by its program's name
/// where the program is the image's, seen from the machine's own root;
/// otherwise by its process alone.
fn named(machine: &Machine, pid: u32) -> String {
    let process = format!("/proc/{pid}");
    let Ok(program) = std::fs::read_link(machine.path(&format!("{process}/exe"))) else {
        return format!("pid {pid}, ended before it could be named");
    };
    // A container's process, seen from the machine, has its root at `/`
    // where the container has a mount namespace of its own: the namespace
    // tells it, as the root tells a `chroot`'s.
    let link = |file: &str| std::fs::read_link(machine.path(file));
    let own_root = link(&format!("{process}/root")).is_ok_and(|root| root == Path::new("/"));
    let own_mounts = matches!(
        (link(&format!("{process}/ns/mnt")), link(MACHINE_MOUNTS)),
        (Ok(mounts), Ok(machine_s)) if mounts == machine_s
    );
    match program.file_name() {
        Some(name)
            if own_root
                && own_mounts
                && program.starts_with(IMAGE)
                && !program.starts_with(LOCAL) =>
        {
            format!("{} (pid {pid})", name.to_string_lossy())
        }
        _ => format!("a program of the person's own (pid {pid})"),
    }
}

/// The control group `path` said as the record may say it: each unit of
/// it by its name where the unit is the image's or one systemd or logind
/// names by a number, otherwise as a unit of the person's own.
fn group_said(machine: &Machine, path: &str) -> String {
    path.split('/')
        .filter(|unit| !unit.is_empty())
        .fold(String::new(), |mut said, unit| {
            said.push('/');
            if numbered(unit) || UNITS.iter().any(|units| defined(machine, units, unit)) {
                said.push_str(unit);
            } else {
                said.push_str("(a unit of the person's own)");
            }
            said
        })
}

/// Whether `unit` is one systemd or logind names by a number: a user's
/// slice, a login session's scope, a manager's own scope.
fn numbered(unit: &str) -> bool {
    let middle = |prefix: &str, suffix: &str| {
        unit.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .filter(|middle| !middle.is_empty())
    };
    unit == "init.scope"
        || middle("user-", ".slice")
            .is_some_and(|uid| uid.bytes().all(|byte| byte.is_ascii_digit()))
        || middle("session-", ".scope")
            .is_some_and(|id| id.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

/// Whether `unit` -- or the template it is an instance of, `user@.service`
/// for `user@1000.service` -- is defined in the directory `units` of
/// `machine`.
fn defined(machine: &Machine, units: &str, unit: &str) -> bool {
    let template = unit.split_once('@').and_then(|(name, rest)| {
        rest.rsplit_once('.')
            .map(|(_, kind)| format!("{name}@.{kind}"))
    });
    std::iter::once(unit.to_owned())
        .chain(template)
        .any(|name| machine.path(&format!("{units}/{name}")).is_file())
}

/// The control group the task `pid` is in now, as its unified hierarchy's
/// line names it; none where it has ended.
fn group_of(machine: &Machine, pid: u32) -> Option<String> {
    machine
        .text(&format!("/proc/{pid}/cgroup"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
}

/// `nanoseconds` from the first write said: `1.2 ms after`, `3.4 ms
/// before`.
fn relative(nanoseconds: i64) -> String {
    if nanoseconds < 0 {
        format!("{} before", milliseconds(-nanoseconds))
    } else {
        format!("{} after", milliseconds(nanoseconds))
    }
}

/// `count` times, said.
fn times(count: u32) -> String {
    match count {
        1 => "once".to_owned(),
        count => format!("{count} times"),
    }
}

/// `count` tasks, said.
fn tasks(count: usize) -> String {
    match count {
        1 => "1 task".to_owned(),
        count => format!("{count} tasks"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Closing, Last, Phase, Split, Suspend, Synced, Unread, Unsplit, split, unwritten};
    use crate::machine::Machine;
    use crate::resume::trace::read;

    /// What the wall clock reads less the boot clock in the tests' traces.
    const OFFSET: i64 = 1_798_000_000_000_000_000;

    /// When the lid closed, in microseconds of the boot clock.
    const LID: i64 = 325_000_000;

    /// The control groups of the person's session, as the test laptop's
    /// were at a closing (the lidfreeze study's inventory).
    const SESSION: &str = "/user.slice/user-40907.slice/session-c1.scope";
    const MANAGER: &str = "/user.slice/user-40907.slice/user@40907.service";
    const APPS: &str = "/user.slice/user-40907.slice/user@40907.service/app.slice";
    const FILES: &str =
        "/user.slice/user-40907.slice/user@40907.service/app.slice/app-atomos-files.service";
    const PERSON: &str = "/user.slice/user-40907.slice";

    /// A line of a test's trace: its time in microseconds of the boot
    /// clock, its task, pid and CPU, and the event's name and text.
    pub(crate) type Line = (i64, &'static str, u32, u32, String);

    /// A trace of `lines`, as tracefs writes one out.
    pub(crate) fn traced(lines: &[Line]) -> String {
        let mut text = format!(
            "# tracer: nop\n#\n# entries-in-buffer/entries-written: {0}/{0}   #P:12\n#\n",
            lines.len()
        );
        for (micros, task, pid, cpu, event) in lines {
            let context = format!("{task}-{pid}");
            writeln!(
                text,
                "{context:>22} [{cpu:03}] d..2. {:>5}.{:06}: {event}",
                micros / 1_000_000,
                micros % 1_000_000
            )
            .expect("a string takes it");
        }
        text
    }

    fn mark(micros: i64) -> Line {
        (
            micros,
            "bash",
            4040,
            10,
            format!(
                "tracing_mark_write: hardware-harness wall-clock {}",
                micros * 1_000 + OFFSET
            ),
        )
    }

    /// A freeze of `path` PID 1 wrote.
    fn freeze(micros: i64, path: &str) -> Line {
        (
            micros,
            "systemd",
            1,
            2,
            format!("cgroup_freeze: root=0 id=4211 level=3 path={path}"),
        )
    }

    fn frozen(micros: i64, task: &'static str, pid: u32, path: &str) -> Line {
        (
            micros,
            task,
            pid,
            9,
            format!("cgroup_notify_frozen: root=0 id=4211 level=3 path={path} val=1"),
        )
    }

    /// An uninterruptible switch of `task` and the stack its trigger
    /// recorded, one entry each, on CPU 9.
    fn slept(micros: i64, task: &'static str, pid: u32, stack: &[&str]) -> [Line; 2] {
        let frames = stack.iter().fold(String::new(), |mut frames, frame| {
            let _ = write!(frames, "\n => {frame}");
            frames
        });
        [
            (
                micros,
                task,
                pid,
                9,
                format!(
                    "sched_switch: prev_comm={task} prev_pid={pid} prev_prio=120 prev_state=D ==> next_comm=swapper/9 next_pid=0 next_prio=120"
                ),
            ),
            (micros, task, pid, 9, format!("<stack trace>{frames}")),
        ]
    }

    /// A stack of a write waited out, as the kernel names its frames.
    pub(crate) const WRITING: [&str; 10] = [
        "__schedule",
        "schedule",
        "io_schedule",
        "folio_wait_bit_common",
        "folio_wait_writeback",
        "__filemap_fdatawait_range",
        "file_write_and_wait_range",
        "ext4_sync_file",
        "__x64_sys_fsync",
        "do_syscall_64",
    ];

    /// A closing whose phases are `gaps` microseconds long, laid out as
    /// the test laptop's: systemd-sleep's start, PID 1's writes to every
    /// member of the person's slice and to the slice last, the session
    /// frozen at once, the Files service waiting out a write -- its task
    /// asleep uninterruptibly -- and freezing last with every ancestor, the
    /// sleep's entry, the file systems' sync after it, 65 us long, and the
    /// machine's suspend 3.1 ms after the entry.
    pub(crate) fn closing(gaps: [i64; 4]) -> Vec<Line> {
        let exec = LID + gaps[0];
        let written = exec + gaps[1];
        let done = written + gaps[2];
        let entered = done + gaps[3];
        let mut lines = vec![
            mark(LID - 2),
            (
                exec,
                "systemd-sleep",
                4130,
                5,
                "sched_process_exec: filename=/usr/lib/systemd/systemd-sleep pid=4130 old_pid=4130"
                    .to_owned(),
            ),
            freeze(written, SESSION),
            frozen(written + 40, "atomos-composit", 2101, SESSION),
            freeze(written + 60, MANAGER),
            freeze(written + 60, APPS),
            freeze(written + 61, FILES),
        ];
        lines.extend(slept(written + 80, "atomos-files", 2290, &WRITING));
        lines.extend([
            freeze(written + 100, PERSON),
            freeze(written + 110, "/user.slice"),
            frozen(done, "atomos-files", 2290, FILES),
            frozen(done, "atomos-files", 2290, APPS),
            frozen(done, "atomos-files", 2290, MANAGER),
            frozen(done, "atomos-files", 2290, PERSON),
            frozen(done, "atomos-files", 2290, "/user.slice"),
            (
                entered,
                "systemd-sleep",
                4130,
                5,
                "suspend_resume: suspend_enter[1] begin".to_owned(),
            ),
            synced(entered + 2, true),
            synced(entered + 67, false),
            machine_suspended(entered + 3_100),
            mark(entered + 3_000_000),
        ]);
        lines
    }

    /// The kernel's sync of the file systems begun or ended.
    fn synced(micros: i64, begun: bool) -> Line {
        let edge = if begun { "begin" } else { "end" };
        (
            micros,
            "systemd-sleep",
            4130,
            5,
            format!("suspend_resume: sync_filesystems[0] {edge}"),
        )
    }

    /// The machine's suspend begun.
    fn machine_suspended(micros: i64) -> Line {
        (
            micros,
            "systemd-sleep",
            4130,
            5,
            "suspend_resume: machine_suspend[1] begin".to_owned(),
        )
    }

    /// A closing as fast as the test laptop's usual ones: 57.9 ms.
    pub(crate) const FAST: [i64; 4] = [41_300, 13_700, 1_400, 1_500];

    fn closing_of(lines: &[Line]) -> Result<Closing, Unsplit> {
        split(&read(&traced(lines)).expect("reads"), LID * 1_000 + OFFSET)
    }

    fn split_of(lines: &[Line]) -> Result<Split, Unsplit> {
        closing_of(lines).and_then(|closing| closing.phases)
    }

    /// The closing of `lines` said for `machine`.
    fn said_of(lines: &[Line], machine: &Machine) -> String {
        closing_of(lines).expect("split").said(machine)
    }

    /// A machine whose processes run what `programs` says, from the
    /// machine's own root, each in the control group named, and whose
    /// image defines the person's manager and its slices, and the Files
    /// service.
    pub(crate) fn running(directory: &std::path::Path, programs: &[(u32, &str, &str)]) -> Machine {
        let machine = Machine::under(directory);
        for unit in [
            "/usr/lib/systemd/system/user.slice",
            "/usr/lib/systemd/system/user@.service",
            "/usr/lib/systemd/user/app.slice",
            "/usr/lib/systemd/user/session.slice",
            "/usr/lib/systemd/user/app-atomos-files.service",
        ] {
            std::fs::create_dir_all(machine.path(unit).parent().expect("a directory"))
                .expect("laid out");
            machine.write(unit, "[Unit]\n").expect("written");
        }
        for &(pid, program, group) in programs {
            let process = format!("/proc/{pid}");
            std::fs::create_dir_all(machine.path(&process)).expect("laid out");
            std::os::unix::fs::symlink(program, machine.path(&format!("{process}/exe")))
                .expect("linked");
            std::os::unix::fs::symlink("/", machine.path(&format!("{process}/root")))
                .expect("linked");
            std::fs::create_dir_all(machine.path(&format!("{process}/ns"))).expect("laid out");
            std::os::unix::fs::symlink(MOUNTS, machine.path(&format!("{process}/ns/mnt")))
                .expect("linked");
            machine
                .write(&format!("{process}/cgroup"), &format!("0::{group}\n"))
                .expect("written");
        }
        std::fs::create_dir_all(machine.path("/proc/1/ns")).expect("laid out");
        std::os::unix::fs::symlink(MOUNTS, machine.path(super::MACHINE_MOUNTS)).expect("linked");
        machine
    }

    /// The machine's own mount namespace, as the kernel names it.
    const MOUNTS: &str = "mnt:[4026531841]";

    #[test]
    fn a_fast_closing_is_split_into_phases_that_together_are_the_closing() {
        let split = split_of(&closing(FAST)).expect("split");
        assert_eq!(split.phases, FAST.map(|gap| gap * 1_000));
        assert_eq!(split.whole(), 57_900_000);
        assert_eq!(split.slice_written, 110_000);
        assert_eq!(
            split.last,
            Last {
                path: FILES.to_owned(),
                after: 1_400_000,
                pid: 2290
            }
        );
        assert_eq!(split.sleepers.len(), 1);
        assert_eq!(split.sleepers[0].stack, WRITING);
        let whole = closing_of(&closing(FAST)).expect("split");
        assert_eq!(
            whole.suspend,
            Suspend {
                to_machine: Some(3_100_000),
                synced: Synced::Took(65_000)
            }
        );
        let measures = whole.measures("closing");
        let named: Vec<(&str, i64)> = measures
            .iter()
            .map(|measure| (measure.name.as_str(), measure.value))
            .collect();
        assert_eq!(
            named,
            [
                ("closing-exec", 41_300),
                ("closing-request", 13_700),
                ("closing-freeze", 1_400),
                ("closing-entry", 1_500),
                ("closing-suspend", 3_100),
                ("closing-sync", 65)
            ]
        );
        assert_eq!(split.own(), 56_400_000);
        let directory = tempfile::tempdir().expect("a directory");
        let machine = running(directory.path(), &[(2290, "/usr/bin/atomos-files", FILES)]);
        assert_eq!(
            whole.said(&machine),
            "exec 41.3 ms, request 13.7 ms, freeze 1.4 ms, entry 1.5 ms, 57.9 ms from the lid to \
             suspend_enter, 56.4 ms of it the closing's own to the slice frozen; suspend 3.1 ms \
             from suspend_enter to machine_suspend, the kernel's sync of the file systems 0.0 ms \
             in it; 61.0 ms from the lid to machine_suspend; PID 1 wrote the slice's own freeze \
             0.1 ms after its first; the last control group to freeze was \
             /user.slice/user-40907.slice/user@40907.service/app.slice/app-atomos-files.service, \
             1.4 ms after the first write, its last task atomos-files (pid 2290); in it 1 task \
             went into an uninterruptible sleep from the lid to the slice frozen: atomos-files \
             (pid 2290) once, the last 0.0 ms after the first write, its stack innermost first: \
             io_schedule, folio_wait_bit_common, folio_wait_writeback, \
             __filemap_fdatawait_range, file_write_and_wait_range, ext4_sync_file"
        );
    }

    #[test]
    fn a_slow_closing_says_which_phase_held_it_whichever_it_was() {
        for (index, phase) in Phase::ALL.into_iter().enumerate() {
            let mut gaps = FAST;
            gaps[index] = 900_000;
            let split = split_of(&closing(gaps)).expect("split");
            assert_eq!(split.phases, gaps.map(|gap| gap * 1_000), "{phase:?}");
            let longest = Phase::ALL
                .into_iter()
                .zip(split.phases)
                .max_by_key(|&(_, length)| length)
                .map(|(phase, _)| phase);
            assert_eq!(longest, Some(phase));
            assert_eq!(split.whole(), gaps.iter().sum::<i64>() * 1_000);
            assert_eq!(split.own(), gaps[..3].iter().sum::<i64>() * 1_000);
        }
        assert_eq!(
            Phase::ALL.map(Phase::word),
            ["exec", "request", "freeze", "entry"]
        );
    }

    #[test]
    fn each_step_a_split_needs_is_named_where_it_is_missing_and_nothing_is_guessed() {
        for (left_out, missing) in [
            (
                "sched_process_exec",
                "start of systemd-sleep before suspend_enter",
            ),
            ("suspend_enter", "begin of suspend_enter"),
            (
                "cgroup_freeze",
                "freeze PID 1 wrote under /user.slice before suspend_enter",
            ),
            (
                "path=/user.slice val=1",
                "/user.slice frozen before suspend_enter",
            ),
            (
                "cgroup_freeze: root=0 id=4211 level=3 path=/user.slice\n",
                "freeze of /user.slice itself before it froze",
            ),
        ] {
            let lines: Vec<Line> = closing(FAST)
                .into_iter()
                .filter(|line| !format!("{}\n", line.4).contains(left_out))
                .collect();
            let refused = split_of(&lines).expect_err("unsplit");
            assert_eq!(refused, Unsplit::Missing(missing));
            assert_eq!(
                refused.to_string(),
                format!("its trace holds no {missing} after the lid closed")
            );
        }
        // systemd-sleep started before the lid, of an earlier sleep, is no
        // answer to this lid.
        let mut early = closing(FAST);
        early[1].0 = LID - 1;
        early.sort_by_key(|line| line.0);
        assert_eq!(
            split_of(&early).expect_err("unsplit"),
            Unsplit::Missing("start of systemd-sleep before suspend_enter")
        );
        // Another program's start is none of systemd-sleep's.
        let mut other = closing(FAST);
        other[1].4 =
            "sched_process_exec: filename=/usr/lib/systemd/systemd-sleepy pid=4130 old_pid=4130"
                .to_owned();
        assert_eq!(
            split_of(&other).expect_err("unsplit"),
            Unsplit::Missing("start of systemd-sleep before suspend_enter")
        );
        // A freeze outside the person's slice, one a user's manager wrote,
        // and one after the entry, are none of the sleep's.
        let mut outside: Vec<Line> = closing(FAST)
            .into_iter()
            .map(|mut line| {
                line.4 = line.4.replace(
                    "cgroup_freeze: root=0 id=4211 level=3 path=/user.slice",
                    "cgroup_freeze: root=0 id=4211 level=3 path=/user.slicer",
                );
                line
            })
            .collect();
        let last = outside.len() - 1;
        outside.insert(last, freeze(LID + 100_000, SESSION));
        let mut manager = freeze(LID + 42_000, APPS);
        manager.1 = "systemd";
        manager.2 = 2990;
        outside.insert(2, manager);
        assert_eq!(
            split_of(&outside).expect_err("unsplit"),
            Unsplit::Missing("freeze PID 1 wrote under /user.slice before suspend_enter")
        );
    }

    #[test]
    fn a_trace_that_lost_events_holds_no_mark_or_began_after_the_lid_is_not_split() {
        let text = traced(&closing(FAST)).replace("21/21", "19/21");
        assert_eq!(
            split(&read(&text).expect("reads"), LID * 1_000 + OFFSET),
            Err(Unsplit::Lost(2))
        );
        let unmarked: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| !line.4.contains("wall-clock"))
            .collect();
        let refused = split_of(&unmarked).expect_err("unmarked");
        assert_eq!(refused, Unsplit::Unmarked);
        assert_eq!(
            refused.to_string(),
            "its trace holds no mark of the wall clock"
        );
        assert_eq!(Unsplit::Lost(2).to_string(), "its trace lost 2 events");
        let unread = super::recorded("", LID * 1_000 + OFFSET).expect_err("unread");
        assert!(matches!(unread, Unsplit::Unread(_)), "{unread:?}");
        assert!(
            atomos_error::said(&unread)
                .starts_with("its trace does not read: the trace says nowhere"),
            "{}",
            atomos_error::said(&unread)
        );
        // The lid closed 3 us before the trace's first mark, and at the
        // least time a wall clock holds.
        for closed in [(LID - 5) * 1_000 + OFFSET, i64::MIN] {
            let refused = split(&read(&traced(&closing(FAST))).expect("reads"), closed)
                .expect_err("uncovered");
            assert_eq!(refused, Unsplit::Uncovered);
            assert_eq!(refused.to_string(), "its trace began after the lid closed");
        }
    }

    #[test]
    fn the_slice_itself_is_the_last_to_freeze_where_nothing_under_it_was_left() {
        // Every member frozen before the slice's own write: only the slice
        // froze in the window, in its writer's task.
        let lines: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| {
                !line.4.contains("cgroup_notify_frozen") || line.4.contains("path=/user.slice val")
            })
            .map(|mut line| {
                if line.4.contains("path=/user.slice val=1") {
                    line.1 = "systemd";
                    line.2 = 1;
                }
                line
            })
            .collect();
        let split = split_of(&lines).expect("split");
        assert_eq!(
            split.last,
            Last {
                path: "/user.slice".to_owned(),
                after: 1_400_000,
                pid: 1
            }
        );
    }

    #[test]
    fn a_group_frozen_by_its_own_task_after_its_member_is_the_last_not_the_member() {
        // The person's manager froze its own task last, in its own task,
        // long after its member the Files service froze.
        let written = LID + FAST[0] + FAST[1];
        let mut lines: Vec<Line> = closing(FAST)
            .into_iter()
            .map(|mut line| {
                if line.4.contains("cgroup_notify_frozen") && line.4.contains("app") {
                    line.0 = written + 500;
                }
                line
            })
            .collect();
        lines.sort_by_key(|line| line.0);
        // The manager's own task froze it, and with it every ancestor.
        for line in &mut lines {
            if line.4.contains("cgroup_notify_frozen") && line.0 == written + FAST[2] {
                line.1 = "systemd";
                line.2 = 2990;
            }
        }
        let split = split_of(&lines).expect("split");
        assert_eq!(
            split.last,
            Last {
                path: MANAGER.to_owned(),
                after: 1_400_000,
                pid: 2990
            }
        );
    }

    #[test]
    fn each_task_is_named_by_its_program_only_where_it_is_the_image_s() {
        let mut lines = closing(FAST);
        let written = LID + FAST[0] + FAST[1];
        // More sleepers in the Files service's group -- twice one of them,
        // once one before the freeze began -- one that ended since (2600),
        // and one in another group, which is not said.
        for (micros, task, pid) in [
            (-30_000, "worker", 2800_u32),
            (300, "gvfsd", 2400),
            (310, "mine.py", 2500),
            (320, "mine.py", 2500),
            (330, "gone", 2600),
            (340, "pipewire", 2700),
            (350, "worker", 2800),
        ] {
            lines.extend(slept(written + micros, task, pid, &["schedule", "msleep"]));
        }
        lines.sort_by_key(|line| line.0);
        let whole = closing_of(&lines).expect("split");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = running(
            directory.path(),
            &[
                (2290, "/usr/bin/atomos-files", FILES),
                (2400, "/usr/libexec/gvfsd", FILES),
                (2500, "/usr/bin/python3.13", FILES),
                (
                    2700,
                    "/usr/bin/pipewire",
                    "/user.slice/user-40907.slice/user@40907.service/session.slice/pipewire.service",
                ),
                (2800, "/home/person/bin/worker", FILES),
            ],
        );
        // A script the image's interpreter runs is said by the interpreter.
        let said = whole.said(&machine);
        let sleepers = said.split_once("; in it ").expect("sleepers said").1;
        assert_eq!(
            sleepers,
            "4 tasks went into an uninterruptible sleep from the lid to the slice frozen: \
             python3.13 (pid 2500) 2 times, the last 0.3 ms after the first write, its stack \
             innermost first: msleep; a program of the person's own (pid 2800) 2 times, the \
             last 0.3 ms after the first write, its stack innermost first: msleep; atomos-files \
             (pid 2290) once, the last 0.0 ms after the first write, its stack innermost first: \
             io_schedule, folio_wait_bit_common, folio_wait_writeback, \
             __filemap_fdatawait_range, file_write_and_wait_range, ext4_sync_file; 1 more"
        );
        assert!(
            !said.contains("mine.py"),
            "a script's own name is never said"
        );
        // A program under the machine's own /usr/local is the person's.
        std::fs::remove_file(machine.path("/proc/2290/exe")).expect("removed");
        std::os::unix::fs::symlink(
            "/usr/local/bin/atomos-files",
            machine.path("/proc/2290/exe"),
        )
        .expect("linked");
        assert!(
            whole
                .said(&machine)
                .contains("its last task a program of the person's own (pid 2290)")
        );
        std::fs::remove_file(machine.path("/proc/2290/exe")).expect("removed");
        std::os::unix::fs::symlink("/usr/bin/atomos-files", machine.path("/proc/2290/exe"))
            .expect("linked");
        // A program of the image in a container's mount namespace is the
        // person's, its root at `/` all the same.
        std::fs::remove_file(machine.path("/proc/2290/ns/mnt")).expect("removed");
        std::os::unix::fs::symlink("mnt:[4026532771]", machine.path("/proc/2290/ns/mnt"))
            .expect("linked");
        assert!(
            whole
                .said(&machine)
                .contains("its last task a program of the person's own (pid 2290)")
        );
        std::fs::remove_file(machine.path("/proc/2290/ns/mnt")).expect("removed");
        std::os::unix::fs::symlink(MOUNTS, machine.path("/proc/2290/ns/mnt")).expect("linked");
        // So is one seen from a `chroot`'s root.
        std::fs::remove_file(machine.path("/proc/2290/root")).expect("removed");
        std::os::unix::fs::symlink("/var/lib/containers/x", machine.path("/proc/2290/root"))
            .expect("linked");
        assert!(
            whole
                .said(&machine)
                .contains("its last task a program of the person's own (pid 2290)")
        );
        // A task that ended since is named by its process alone; it is
        // still the one that froze its group last.
        let ended = Machine::under(directory.path().join("ended"));
        let said = said_of(&closing(FAST), &ended);
        assert!(
            said.contains(
                "its last task pid 2290, ended before it could be named; in it 1 task went \
                 into an uninterruptible sleep from the lid to the slice frozen: pid 2290, \
                 ended before it could be named once"
            ),
            "{said}"
        );
    }

    #[test]
    fn a_sleep_that_began_before_the_freeze_is_said_before_its_first_write() {
        let mut lines = closing(FAST);
        let written = LID + FAST[0] + FAST[1];
        // The Files service's task went into its wait 12 ms before PID 1's
        // first write and is not seen again until the slice froze.
        lines.retain(|line| !(line.4.contains("prev_state=D") || line.4.starts_with("<stack")));
        lines.extend(slept(written - 12_000, "atomos-files", 2290, &WRITING));
        lines.sort_by_key(|line| line.0);
        let whole = closing_of(&lines).expect("split");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = running(directory.path(), &[(2290, "/usr/bin/atomos-files", FILES)]);
        assert!(
            whole
                .said(&machine)
                .contains("atomos-files (pid 2290) once, the last 12.0 ms before the first write"),
            "{}",
            whole.said(&machine)
        );
    }

    #[test]
    fn a_group_is_said_by_each_unit_only_where_the_image_or_systemd_names_it() {
        let lines: Vec<Line> = closing(FAST)
            .into_iter()
            .map(|mut line| {
                line.4 = line
                    .4
                    .replace("app-atomos-files.service", "run-u42.service");
                line
            })
            .collect();
        let whole = closing_of(&lines).expect("split");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = running(directory.path(), &[]);
        assert!(
            whole.said(&machine).contains(
                "the last control group to freeze was \
                 /user.slice/user-40907.slice/user@40907.service/app.slice/(a unit of the \
                 person's own), 1.4 ms after"
            ),
            "{}",
            whole.said(&machine)
        );
        for (unit, numbered) in [
            ("init.scope", true),
            ("user-1000.slice", true),
            ("user-.slice", false),
            ("user-10x0.slice", false),
            ("session-c1.scope", true),
            ("session-.scope", false),
            ("session-c-1.scope", false),
            ("run-u42.service", false),
        ] {
            assert_eq!(super::numbered(unit), numbered, "{unit}");
        }
        // An instance is the image's where its template is.
        assert!(super::defined(
            &machine,
            "/usr/lib/systemd/system",
            "user@40907.service"
        ));
        assert!(!super::defined(
            &machine,
            "/usr/lib/systemd/system",
            "getty@tty1.service"
        ));
    }

    #[test]
    fn a_freeze_no_task_slept_through_says_so_and_each_form_of_a_stack_is_said() {
        let lines: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| !line.4.contains("prev_state=D") && !line.4.starts_with("<stack"))
            .collect();
        let whole = closing_of(&lines).expect("split");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = running(directory.path(), &[(2290, "/usr/bin/atomos-files", FILES)]);
        assert!(
            whole.said(&machine).ends_with(
                "its last task atomos-files (pid 2290); in it no task went into an \
                 uninterruptible sleep from the lid to the slice frozen"
            ),
            "{}",
            whole.said(&machine)
        );
        // A stack the kernel wrote no frame of, one of the scheduler's
        // frames alone, and one whose tracing frames come before the
        // scheduler's: each is said from the frame after the scheduler's
        // entry.
        for (stack, ending) in [
            ("<stack trace>", "its stack not recorded"),
            (
                "<stack trace>\n => __schedule\n => schedule",
                "its stack holds the scheduler's frames alone",
            ),
            (
                "<stack trace>\n => trace_event_raw_event_sched_switch\n => __traceiter_sched_switch\n \
                 => __schedule\n => msleep",
                "its stack innermost first: msleep",
            ),
            (
                "<stack trace>\n => __schedule\n => schedule\n => schedule_timeout\n => msleep",
                "its stack innermost first: schedule_timeout, msleep",
            ),
            // A frame the kernel could not name is said as an address, not
            // by it.
            (
                "<stack trace>\n => schedule\n => 0xffffffffc0a1b2c3\n => 0\n => msleep",
                "its stack innermost first: (an address), (an address), msleep",
            ),
        ] {
            let mut lines = closing(FAST);
            for line in &mut lines {
                if line.4.starts_with("<stack") {
                    stack.clone_into(&mut line.4);
                }
            }
            let said = said_of(&lines, &machine);
            assert!(
                said.ends_with(&format!(
                    "once, the last 0.0 ms after the first write, {ending}"
                )),
                "{said}"
            );
        }
    }

    #[test]
    fn the_sleep_after_its_entry_is_measured_apart_with_its_sync_or_said_missing() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = running(directory.path(), &[]);
        let entered = LID + FAST.iter().sum::<i64>();
        // A slow sync, as the test laptop's slow closings were: the
        // closing's own part is as fast as ever, and the sleep after its
        // entry holds the sync.
        let slow: Vec<Line> = closing(FAST)
            .into_iter()
            .map(|line| {
                if line.4.ends_with("sync_filesystems[0] end") {
                    synced(entered + 868_002, false)
                } else if line.4.contains("machine_suspend") {
                    machine_suspended(entered + 870_000)
                } else {
                    line
                }
            })
            .collect();
        let whole = closing_of(&slow).expect("split");
        assert_eq!(
            whole.suspend,
            Suspend {
                to_machine: Some(870_000_000),
                synced: Synced::Took(868_000_000)
            }
        );
        assert_eq!(whole.phases.as_ref().map(Split::own), Ok(56_400_000));
        assert!(
            whole.said(&machine).contains(
                "; suspend 870.0 ms from suspend_enter to machine_suspend, the kernel's sync of \
                 the file systems 868.0 ms in it; 927.9 ms from the lid to machine_suspend;"
            ),
            "{}",
            whole.said(&machine)
        );
        // Begun, and its end not in the trace before the machine's suspend.
        let unended: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| !line.4.ends_with("sync_filesystems[0] end"))
            .collect();
        let whole = closing_of(&unended).expect("split");
        assert_eq!(whole.suspend.synced, Synced::Unended);
        assert!(
            whole.said(&machine).contains(
                "the kernel's sync of the file systems begun, its end not recorded in it;"
            )
        );
        assert!(
            !whole
                .measures("closing")
                .iter()
                .any(|measure| measure.name == "closing-sync")
        );
        // None: a kernel with `sync_on_suspend` off. A sync before the
        // entry is none of this sleep's.
        let mut unsynced: Vec<Line> = closing(FAST)
            .into_iter()
            .map(|mut line| {
                if line.4.contains("sync_filesystems") {
                    line.0 = LID + 10 + i64::from(line.4.ends_with("end"));
                }
                line
            })
            .collect();
        unsynced.sort_by_key(|line| line.0);
        let whole = closing_of(&unsynced).expect("split");
        assert_eq!(whole.suspend.synced, Synced::Unsynced);
        assert!(
            whole
                .said(&machine)
                .contains("no sync of the file systems recorded in it;")
        );
        assert_eq!(whole.measures("closing").len(), 5);
        // No machine's suspend after the entry: the span is not measured,
        // the sync after the entry is, and nothing sums to it.
        let unsuspended: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| !line.4.contains("machine_suspend"))
            .collect();
        let whole = closing_of(&unsuspended).expect("split");
        assert_eq!(
            whole.suspend,
            Suspend {
                to_machine: None,
                synced: Synced::Took(65_000)
            }
        );
        let said = whole.said(&machine);
        assert!(
            said.contains(
                "56.4 ms of it the closing's own to the slice frozen; no machine_suspend recorded \
                 after suspend_enter, the kernel's sync of the file systems 0.0 ms after it; PID 1 \
                 wrote"
            ),
            "{said}"
        );
        assert!(
            !whole
                .measures("closing")
                .iter()
                .any(|measure| measure.name == "closing-suspend")
        );
    }

    #[test]
    fn a_closing_whose_phases_lack_a_step_still_measures_the_sleep_after_its_entry() {
        // A sleep that freezes no session -- systemd-sleep with
        // SYSTEMD_SLEEP_FREEZE_USER_SESSIONS off -- writes no freeze: its
        // phases are not split, and its sync is measured all the same.
        let lines: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| !line.4.starts_with("cgroup_"))
            .collect();
        let whole = closing_of(&lines).expect("split");
        assert_eq!(
            whole.phases,
            Err(Unsplit::Missing(
                "freeze PID 1 wrote under /user.slice before suspend_enter"
            ))
        );
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(
            whole.said(&running(directory.path(), &[])),
            "its phases were not split: its trace holds no freeze PID 1 wrote under /user.slice \
             before suspend_enter after the lid closed; suspend 3.1 ms from suspend_enter to \
             machine_suspend, the kernel's sync of the file systems 0.0 ms in it"
        );
        let named: Vec<(String, i64)> = whole
            .measures("closing")
            .into_iter()
            .map(|measure| (measure.name, measure.value))
            .collect();
        assert_eq!(
            named,
            [
                ("closing-suspend".to_owned(), 3_100),
                ("closing-sync".to_owned(), 65)
            ]
        );
        // Without the sleep's entry nothing after it is: the whole closing
        // is unsplit, named.
        let unentered: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| !line.4.contains("suspend_enter"))
            .collect();
        assert_eq!(
            closing_of(&unentered),
            Err(Unsplit::Missing("begin of suspend_enter"))
        );
    }

    #[test]
    fn a_group_its_writer_froze_after_a_member_it_froze_earlier_is_the_last() {
        // PID 1 froze an empty member of the manager at once, in its own
        // task, and later wrote the manager's own freeze, which froze the
        // manager -- and every ancestor -- in its task too: the write
        // between them shows the manager froze of its own, not because of
        // the member.
        let written = LID + FAST[0] + FAST[1];
        let done = written + FAST[2];
        let empty = format!("{MANAGER}/background.slice");
        let mut lines: Vec<Line> = closing(FAST)
            .into_iter()
            .filter(|line| !line.4.contains("cgroup_notify_frozen") || line.4.contains(SESSION))
            .collect();
        lines.extend([
            frozen(written + 500, "atomos-files", 2290, FILES),
            frozen(written + 500, "atomos-files", 2290, APPS),
            freeze(written + 600, &empty),
            frozen(written + 601, "systemd", 1, &empty),
            freeze(done - 1, MANAGER),
            frozen(done, "systemd", 1, MANAGER),
            frozen(done, "systemd", 1, PERSON),
            frozen(done, "systemd", 1, "/user.slice"),
        ]);
        lines.sort_by_key(|line| line.0);
        let split = split_of(&lines).expect("split");
        assert_eq!(
            split.last,
            Last {
                path: MANAGER.to_owned(),
                after: 1_400_000,
                pid: 1
            }
        );
    }

    #[test]
    fn another_task_s_event_between_a_member_and_its_ancestor_frozen_is_passed_over() {
        // Between the kernel saying the Files service frozen and its
        // ancestors, in the Files service's task, another task on another
        // CPU went into an uninterruptible sleep, and a step of no task's
        // was written: the ancestors are still the member's.
        let done = LID + FAST[0] + FAST[1] + FAST[2];
        let mut lines = closing(FAST);
        let at = lines
            .iter()
            .position(|line| line.4.ends_with("app-atomos-files.service val=1"))
            .expect("the Files service frozen");
        let [switch, stack] = slept(done, "pipewire", 3012, &["schedule", "msleep"]);
        let after = lines.split_off(at + 1);
        lines.extend([
            switch,
            stack,
            (
                done,
                "kworker/u24:3",
                310,
                7,
                "suspend_resume: thaw_processes[0] end".to_owned(),
            ),
        ]);
        lines.extend(after);
        let split = split_of(&lines).expect("split");
        assert_eq!(
            split.last,
            Last {
                path: FILES.to_owned(),
                after: 1_400_000,
                pid: 2290
            }
        );
    }

    #[test]
    fn what_the_kernel_had_not_yet_written_is_read_from_its_memory_s_account() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = running(directory.path(), &[]);
        let unread = unwritten(&machine).expect_err("no account");
        assert!(matches!(unread, Unread::Machine(_)), "{unread:?}");
        std::fs::create_dir_all(machine.path("/proc")).expect("laid out");
        machine
            .write(
                "/proc/meminfo",
                "MemTotal:       32617176 kB\nDirty:            204800 kB\nWritebackTmp:          0 kB\n",
            )
            .expect("written");
        let unread = unwritten(&machine).expect_err("no writeback");
        assert!(matches!(unread, Unread::Missing("Writeback")), "{unread:?}");
        assert_eq!(unread.to_string(), "/proc/meminfo holds no Writeback in kB");
        machine
            .write(
                "/proc/meminfo",
                "Dirty:            204800 kB\nWriteback:          1024 kB\nWritebackTmp:          0 kB\n",
            )
            .expect("written");
        assert_eq!(unwritten(&machine).expect("read"), [209_715_200, 1_048_576]);
        machine
            .write("/proc/meminfo", "Dirty:  204800 pages\nWriteback:  0 kB\n")
            .expect("written");
        assert!(matches!(unwritten(&machine), Err(Unread::Missing("Dirty"))));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_phases_are_the_gaps_between_the_steps_and_sum_to_the_closing(
            gaps in proptest::array::uniform4(200_i64..2_000_000),
        ) {
            let split = split_of(&closing(gaps)).expect("split");
            prop_assert_eq!(split.phases, gaps.map(|gap| gap * 1_000));
            prop_assert_eq!(split.whole(), gaps.iter().sum::<i64>() * 1_000);
            prop_assert!(split.last.after <= split.phases[2]);
            prop_assert!(split.slice_written <= split.phases[2]);
        }
    }
}
