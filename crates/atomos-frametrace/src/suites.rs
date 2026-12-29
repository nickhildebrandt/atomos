// SPDX-License-Identifier: Apache-2.0

//! The desktop's QEMU suites (roadmap M22.32) with their noise model
//! stated beside them (desktop-quality SP-23, the rulebook's R22.7): how
//! many runs a suite takes, the statistic it says, the spread, and the
//! guard by which a run on a loaded host is repeated and never counted;
//! and the records the suites read of the compositor and of the kernel's
//! trace ([`first_presented`], [`launched`] and [`launched_since`], a
//! start's [`phases`], and the events a trace [`lost`]), which the hardware
//! harness's `app-starts` claim reads on a machine with a GPU too.
//!
//! ## What is gated, and what is measured
//!
//! The crash cycle is a gate: the compositor's descriptors and memory after
//! a hundred crashes ([`leaks`]), counts the code controls (CONTRIBUTING
//! §5d rule 45). An app's processor time from its spawn -- its unit's
//! `ExecMainStartTimestampMonotonic`, before the `execve` -- to the
//! presentation of its first frame is a measurement, ignored by the stages:
//! a speed bound judged in QEMU is liveness only, and the gate it would be
//! needs a quiet machine of its own and a verdict that may stay
//! [`Verdict::Undecided`], neither green nor red. What a person waits --
//! the wall clock from the start to the frame, the same under load -- is
//! the measurement's too.
//!
//! ## The noise model
//!
//! - **The host's load** ([`Guard`]): a machine of the suites is a guest
//!   whose processors are threads of the host's. A guest whose processor
//!   the host took away counts the time it was away as the running task's
//!   processor time -- Debian's kernel accounts no steal into a task's
//!   time (`CONFIG_PARAVIRT_TIME_ACCOUNTING` is off) -- so the most the
//!   host's load can have added to a run's processor time is what it stole
//!   from the guest's processors over the run, which the guest's
//!   `/proc/stat` counts. A run whose steal is at most a fiftieth of the
//!   processor time it measured is quiet and judged; a run with more is
//!   loaded, and one whose steal could not be read is unknown: both are
//!   repeated, never judged ([`Runs`]). The host's processors' pressure is
//!   said beside each run and judges nothing: at the pressures measurement
//!   0380 met, up to 12 %, an app's processor time was the same as below
//!   5 %, and between two build VMs of one size, both quiet by it, it
//!   differed by a third -- what the host's caches and memory give a guest
//!   is no queue's wait, and the budgets' margin carries it.
//! - **The statistic** ([`judged`]): the median of the quiet runs, by the
//!   one definition every measure is said in (`atomos_statistics`,
//!   decision 0343), against a bound -- the last measured figure, or a
//!   gate's budget -- judged by its confidence sequence at 95 %
//!   ([`BudgetSequence`]) run by run in the order the runs ran: decisively
//!   within once the sequence's upper end is at the bound or below it,
//!   decisively above once its lower end is past it, and else by the
//!   median, not decisively. The sequence holds at whatever run the runs
//!   end, however many loaded runs were repeated before. A median is what
//!   a regression of the code moves and one slow run does not.
//! - **The runs** ([`Runs`]): the runs end once as many are quiet as are
//!   asked for; runs that end past their most without them are undecided
//!   ([`Verdict::Undecided`]) and say how many were loaded -- a host that
//!   stayed loaded, which is no fault of the code: neither a pass nor a
//!   failure.

use std::fmt;
use std::time::Duration;

use atomos_statistics::{BudgetSequence, Level, Standing};

use crate::line::Line;

/// How loaded the host was during a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Load {
    /// Below both bounds of the guard: the run is judged.
    Quiet,
    /// Above one of them: the run is repeated.
    Loaded,
    /// One of them could not be read: the run is repeated.
    Unknown,
}

/// The bound of a quiet run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guard {
    /// The most the host may have stolen from the guest's processors over
    /// a run, in thousandths of the processor time the run measured.
    pub steal_per_mille: u32,
}

/// The guard of the desktop's suites: a fiftieth of the processor time
/// measured, so that the host's load can have moved a quiet run by 2 % at
/// most.
pub const GUARD: Guard = Guard {
    steal_per_mille: 20,
};

impl Guard {
    /// The load a run that measured `spent` of processor time met: the
    /// host having stolen `stolen` from the guest's processors over it,
    /// where both readings of the steal were taken.
    #[must_use]
    pub fn load(self, stolen: Option<Duration>, spent: Duration) -> Load {
        let Some(stolen) = stolen.filter(|_| !spent.is_zero()) else {
            return Load::Unknown;
        };
        if stolen.as_micros().saturating_mul(1000)
            > spent
                .as_micros()
                .saturating_mul(u128::from(self.steal_per_mille))
        {
            Load::Loaded
        } else {
            Load::Quiet
        }
    }
}

/// The runs a gate took: the values of its quiet runs, and how many runs
/// were not judged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Runs {
    /// The quiet runs' values, in the order they ran.
    quiet: Vec<i64>,
    /// The loaded runs.
    loaded: usize,
    /// The runs whose load was unknown.
    unknown: usize,
}

impl Runs {
    /// A run of `value` that met `load`: kept where it was quiet, counted
    /// where it was not.
    pub fn add(&mut self, value: i64, load: Load) {
        match load {
            Load::Quiet => self.quiet.push(value),
            Load::Loaded => self.loaded += 1,
            Load::Unknown => self.unknown += 1,
        }
    }

    /// Whether the gate has the `wanted` quiet runs it judges, or has run
    /// its `most` and ends without them.
    #[must_use]
    pub fn ended(&self, wanted: usize, most: usize) -> bool {
        self.quiet.len() >= wanted || self.taken() >= most
    }

    /// How many runs were taken.
    #[must_use]
    pub fn taken(&self) -> usize {
        self.quiet.len() + self.loaded + self.unknown
    }

    /// The quiet runs' values.
    #[must_use]
    pub fn quiet(&self) -> &[i64] {
        &self.quiet
    }

    /// The verdict of the runs against `budget`, the gate asking `wanted`
    /// quiet runs.
    #[must_use]
    pub fn verdict(&self, budget: i64, wanted: usize) -> Verdict {
        if self.quiet.len() < wanted {
            return Verdict::Undecided {
                quiet: self.quiet.len(),
                loaded: self.loaded,
                unknown: self.unknown,
            };
        }
        judged(&self.quiet, budget)
    }
}

/// The median of a gate's quiet runs, as its confidence sequence holds it
/// once the runs end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Median {
    /// The runs' own median, to the nearest whole unit.
    pub point: i64,
    /// The sequence's lower bound; none where the runs are too few for one.
    pub lower: Option<i64>,
    /// Its upper bound, likewise.
    pub upper: Option<i64>,
    /// The run at which the sequence decided the bound, where it did.
    pub decided_at: Option<usize>,
    /// How many runs it holds.
    pub runs: usize,
}

/// A gate's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The median within the budget.
    Within(Median, Standing),
    /// The median above it.
    Above(Median, Standing),
    /// Too few quiet runs: the host was loaded, or its load unknown, in
    /// the others. Neither green nor red: the runs are to be taken again.
    Undecided {
        /// The quiet runs.
        quiet: usize,
        /// The loaded ones.
        loaded: usize,
        /// Those whose load was unknown.
        unknown: usize,
    },
}

impl Verdict {
    /// Whether the median is within its bound, or none where the runs are
    /// undecided.
    #[must_use]
    pub const fn holds(&self) -> Option<bool> {
        match self {
            Self::Within(..) => Some(true),
            Self::Above(..) => Some(false),
            Self::Undecided { .. } => None,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said = |f: &mut fmt::Formatter<'_>, median: &Median, standing: &Standing| {
            let bound =
                |value: Option<i64>| value.map_or_else(|| "-".to_owned(), |v| v.to_string());
            let decided = median.decided_at.map_or_else(String::new, |run| {
                format!(", decided at run {run} of {}", median.runs)
            });
            write!(
                f,
                "median {} ({}{decided}; 95 % between {} and {})",
                median.point,
                standing.word(),
                bound(median.lower),
                bound(median.upper)
            )
        };
        match self {
            Self::Within(median, standing) | Self::Above(median, standing) => {
                said(f, median, standing)
            }
            Self::Undecided {
                quiet,
                loaded,
                unknown,
            } => write!(
                f,
                "undecided: {quiet} quiet run(s), {loaded} on a loaded host, {unknown} whose \
                 load was unknown"
            ),
        }
    }
}

/// The verdict of `values`, runs in the order they ran, against `budget`:
/// their median within the budget or above it, as its confidence sequence
/// at 95 % decided it run by run, or else by the median itself
/// ([`BudgetSequence::standing`]). No values are undecided.
#[must_use]
pub fn judged(values: &[i64], budget: i64) -> Verdict {
    let mut judged = BudgetSequence::of_integer(Level::MEDIAN, budget, Level::percent::<95>());
    for value in values {
        judged.observe_integer(*value);
    }
    let sequence = judged.sequence();
    let (Some(point), Some(standing)) = (sequence.point_rounded(), judged.standing()) else {
        return Verdict::Undecided {
            quiet: 0,
            loaded: 0,
            unknown: 0,
        };
    };
    let median = Median {
        point,
        lower: sequence.lower_rounded(),
        upper: sequence.upper_rounded(),
        decided_at: judged.decided_at(),
        runs: sequence.count(),
    };
    if standing.holds() {
        Verdict::Within(median, standing)
    } else {
        Verdict::Above(median, standing)
    }
}

/// What a process of the compositor held, read before a cycle of crashes
/// and after it: its open descriptors and its proportional set size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Its open file descriptors.
    pub descriptors: u32,
    /// Its proportional set size, in KiB.
    pub pss_kib: u64,
}

/// The most the compositor's descriptors may differ from before a crash
/// cycle after it, either way (desktop-quality ST-5).
pub const DESCRIPTOR_SLACK: u32 = 2;

/// The most its proportional set size may have grown, in KiB: 1 MiB
/// (desktop-quality ST-5).
pub const PSS_SLACK_KIB: u64 = 1024;

/// What a cycle of crashes left held, where it left more than ST-5
/// allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leak {
    /// Descriptors more or fewer than [`DESCRIPTOR_SLACK`] away.
    Descriptors {
        /// Before.
        before: u32,
        /// After.
        after: u32,
    },
    /// Memory grown past [`PSS_SLACK_KIB`].
    Memory {
        /// Before, in KiB.
        before_kib: u64,
        /// After, in KiB.
        after_kib: u64,
    },
}

impl fmt::Display for Leak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Descriptors { before, after } => write!(
                f,
                "{after} descriptors open after the cycle, {before} before: more than \
                 {DESCRIPTOR_SLACK} apart"
            ),
            Self::Memory {
                before_kib,
                after_kib,
            } => write!(
                f,
                "{after_kib} KiB proportional set size after the cycle, {before_kib} KiB before: \
                 grown by more than {PSS_SLACK_KIB} KiB"
            ),
        }
    }
}

/// What a cycle of crashes left, `after` against `before`: nothing more
/// than ST-5 allows, or each leak.
#[must_use]
pub fn leaks(before: Held, after: Held) -> Vec<Leak> {
    let mut leaks = Vec::new();
    if before.descriptors.abs_diff(after.descriptors) > DESCRIPTOR_SLACK {
        leaks.push(Leak::Descriptors {
            before: before.descriptors,
            after: after.descriptors,
        });
    }
    if after.pss_kib > before.pss_kib.saturating_add(PSS_SLACK_KIB) {
        leaks.push(Leak::Memory {
            before_kib: before.pss_kib,
            after_kib: after.pss_kib,
        });
    }
    leaks
}

/// What starts the compositor's line of a window's first presentation
/// (`atomos-compositor`'s `session::first_presentation`), held to the
/// compositor's `data/first-presentation.said`, which the compositor's own
/// test holds its line to.
pub const FIRST_PRESENTED: &str = "a window was first presented: process ";

/// A window's first presentation, as the compositor said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstPresented {
    /// The window's client's process.
    pub pid: i64,
    /// The application's ID, `unnamed` where the window gave none.
    pub application: String,
    /// The presentation's time, in microseconds of `CLOCK_MONOTONIC`.
    pub at_us: i64,
    /// The processor time the process had spent by then, in microseconds.
    pub processor_us: i64,
}

/// The first presentation `line` says -- the compositor's line, whatever
/// the console or the journal put before it -- where it names a process
/// and the processor time it spent; none for any other line.
#[must_use]
pub fn first_presented(line: &str) -> Option<FirstPresented> {
    let rest = line.split_once(FIRST_PRESENTED)?.1;
    let (pid, rest) = rest.split_once(", application ")?;
    let (application, rest) = rest.split_once(", at ")?;
    let (at, rest) = rest.split_once(" us, after ")?;
    let spent = rest.strip_suffix(" us of its processor time")?;
    Some(FirstPresented {
        pid: pid.parse().ok()?,
        application: application.to_owned(),
        at_us: at.parse().ok()?,
        processor_us: spent.parse().ok()?,
    })
}

/// The time of `line`, an event `name` of a tracefs trace, in microseconds
/// of the trace's clock, and what the event says after its name.
fn traced<'a>(line: &'a str, name: &str) -> Option<(i64, &'a str)> {
    let (head, fields) = line.split_once(&format!(": {name}: "))?;
    let (seconds, micros) = head.split_whitespace().last()?.split_once('.')?;
    if micros.len() != 6 {
        return None;
    }
    let at = seconds
        .parse::<i64>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(micros.parse().ok()?)?;
    Some((at, fields))
}

/// The program and process of a `sched_process_exec` event's fields.
fn executed(fields: &str) -> Option<(&str, i64)> {
    let mut words = fields.split_whitespace();
    let filename = words.next()?.strip_prefix("filename=")?;
    let pid = words.next()?.strip_prefix("pid=")?.parse().ok()?;
    Some((filename, pid))
}

/// An app's launch in the kernel's trace (desktop-quality SE-3's launch
/// request to `execve`), in microseconds: from the last `execve` of a
/// program at `launcher` before the process `pid` was first executed --
/// the launcher's request, `busctl` asking the session bus for the
/// activation -- to the app's own `execve` of `program`, the last of `pid`
/// after systemd's executor's, both `sched_process_exec` events of
/// `trace`, tracefs's `trace` file as read; none where either is missing.
#[must_use]
pub fn launched(trace: &str, launcher: &str, (pid, program): (i64, &str)) -> Option<i64> {
    let events = executions(trace);
    let first = events.iter().position(|(_, _, process)| *process == pid)?;
    let requested = events[..=first]
        .iter()
        .rev()
        .find(|(_, filename, _)| *filename == launcher)?
        .0;
    started(&events, (pid, program))?.checked_sub(requested)
}

/// An app's launch (desktop-quality SE-3's launch request to `execve`)
/// where no program's `execve` is the request -- the hardware harness asks
/// the person's service manager for the app's unit itself --, in
/// microseconds: from `requested_us`, the request's moment on the trace's
/// clock, to the app's own `execve` of `program`, the last of the process
/// `pid` in `trace`, as [`launched`] reads it; none where that `execve` is
/// not in the trace or precedes the request.
#[must_use]
pub fn launched_since(trace: &str, requested_us: i64, (pid, program): (i64, &str)) -> Option<i64> {
    started(&executions(trace), (pid, program))?
        .checked_sub(requested_us)
        .filter(|launch| *launch >= 0)
}

/// Every `sched_process_exec` event of `trace`: its time, its program and
/// its process.
fn executions(trace: &str) -> Vec<(i64, &str, i64)> {
    trace
        .lines()
        .filter_map(|line| {
            let (at, fields) = traced(line, "sched_process_exec")?;
            let (filename, process) = executed(fields)?;
            Some((at, filename, process))
        })
        .collect()
}

/// The time of the last of `events` the process `pid` executed, where it
/// executed `program`: the app's own `execve`, after systemd's
/// executor's; none where the last is another program's, so that a trace
/// that lost the app's own never counts from the executor's.
fn started(events: &[(i64, &str, i64)], (pid, program): (i64, &str)) -> Option<i64> {
    events
        .iter()
        .rev()
        .find(|(_, _, process)| *process == pid)
        .filter(|(_, filename, _)| *filename == program)
        .map(|(at, _, _)| *at)
}

/// The events `trace`, tracefs's `trace` file as read, is known to have
/// lost: those overwritten before it was read -- its header's account of
/// the events written and kept ([`Line::Account`]) -- and one
/// at least for each line in which the kernel said it lost some; none
/// where the trace accounts for none of its events, so that a loss could
/// not be seen.
#[must_use]
pub fn lost(trace: &str) -> Option<u64> {
    let mut accounted = None;
    let mut losses: u64 = 0;
    for line in trace.lines() {
        match crate::line::read(line) {
            Ok(Line::Account { kept, written }) => {
                accounted = Some(written.saturating_sub(kept));
            }
            Ok(Line::Loss) => losses = losses.saturating_add(1),
            Ok(Line::Blank | Line::Header | Line::Event(_) | Line::Frame(_)) | Err(_) => {}
        }
    }
    accounted.map(|overwritten| overwritten.saturating_add(losses))
}

/// The kernel probes a start's phases are read from ([`phases`]), as lines
/// of tracefs's `kprobe_events`, on x86-64's system call wrappers, whose
/// one argument is the caller's saved registers (`%si` at 104, `%di` at
/// 112): each `openat`'s path, each `connect`'s socket and the path of a
/// local one (`sun_path`, 2 bytes into the address), and each `sendmsg`'s
/// socket; and the compositor's side as the fluidity harness probes it
/// ([`tracefs::PROBES`](crate::tracefs::PROBES)), each atomic commit's call
/// and return.
pub const PHASE_PROBES: [&str; 5] = [
    "p:start_open __x64_sys_openat name=+0(+104(%di)):ustring",
    "p:start_connect __x64_sys_connect fd=+112(%di):s32 path=+2(+104(%di)):ustring",
    "p:start_send __x64_sys_sendmsg fd=+112(%di):s32",
    crate::tracefs::PROBES[1],
    crate::tracefs::PROBES[2],
];

/// The events a start's phases are read from, as directories under
/// `events/`: the probes of [`PHASE_PROBES`] in their two groups, and the
/// event DRM delivers for a page flip, on a display with blanks and on one
/// without (whose flips DRM's helpers answer at once).
pub const PHASE_EVENTS: [&str; 3] = [
    "kprobes",
    crate::tracefs::GROUP,
    "drm/drm_vblank_event_delivered",
];
/// What a start's main thread did on its way to its first frame, each in
/// microseconds from its own `execve`, as the probes of [`PHASE_PROBES`]
/// traced it: where the time of a start goes, said beside its figures and
/// judging nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Phases {
    /// The end of the dynamic loader's first loading: the last library
    /// opened before the first file that is none.
    pub loaded: Option<i64>,
    /// The connection to the compositor's socket.
    pub wayland: Option<i64>,
    /// The first font opened.
    pub font: Option<i64>,
    /// The first file of an icon theme opened.
    pub icons: Option<i64>,
    /// The first graphics driver's library opened, and its path.
    pub driver: Option<(i64, String)>,
    /// The last library opened.
    pub libraries: Option<i64>,
    /// The first render node opened (`/dev/dri`).
    pub render_node: Option<i64>,
    /// The first and the last file of Mesa's shader cache opened.
    pub shader_cache: Option<(i64, i64)>,
    /// Each message sent to the compositor from the render node's opening
    /// -- the connection's, where none was opened -- to the presentation.
    pub sends: Vec<i64>,
    /// The first frame's presentation.
    pub presented: i64,
    /// The atomic commits, by any process, from the last message to the
    /// compositor to the presentation.
    pub atomics: usize,
    /// The last atomic commit called by the presentation: its call, and its
    /// return.
    pub atomic: Option<(i64, Option<i64>)>,
    /// The first page flip's event DRM delivered from that commit's call
    /// on: its flip.
    pub flip: Option<i64>,
    /// The files opened in all.
    pub opens: usize,
}

/// One probed event of the main thread: its time, and its path or socket.
enum Probed<'a> {
    /// A file opened.
    Open(i64, &'a str),
    /// A socket connected, and its path.
    Connect(i64, &'a str, &'a str),
    /// A message sent on a socket.
    Send(i64, &'a str),
}

/// The task (thread) of a tracefs line: the number after the last `-` of
/// its first word.
fn task(line: &str) -> Option<i64> {
    line.split_once(" [")?
        .0
        .trim()
        .rsplit_once('-')?
        .1
        .parse()
        .ok()
}

/// The value of the field `name` of a probe's `fields`, a string's without
/// its quotes.
fn field<'a>(fields: &'a str, name: &str) -> &'a str {
    fields
        .split_once(&format!(" {name}="))
        .map_or("", |(_, value)| match value.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').map_or(quoted, |(value, _)| value),
            None => value.split_whitespace().next().unwrap_or(""),
        })
}

/// Whether `path` is a library the dynamic loader or a driver's loader
/// opens.
fn library(path: &str) -> bool {
    path.contains(".so") || path.contains("glibc-hwcaps")
}

/// The last `execve` of the process `pid` in `trace`, where it executed
/// `program`, and its main thread's probed events from then on; none
/// where that `execve` is not there -- systemd's executor's before it is
/// not the app's.
fn main_thread<'a>(trace: &'a str, (pid, program): (i64, &str)) -> Option<(i64, Vec<Probed<'a>>)> {
    let mut exec = None;
    let mut marks = Vec::new();
    for line in trace.lines().filter(|line| task(line) == Some(pid)) {
        if let Some((at, fields)) = traced(line, "sched_process_exec") {
            exec = executed(fields)
                .filter(|(filename, _)| *filename == program)
                .map(|_| at);
            marks.clear();
        } else if let Some((at, fields)) = traced(line, "start_open") {
            marks.push(Probed::Open(at, field(fields, "name")));
        } else if let Some((at, fields)) = traced(line, "start_connect") {
            marks.push(Probed::Connect(
                at,
                field(fields, "fd"),
                field(fields, "path"),
            ));
        } else if let Some((at, fields)) = traced(line, "start_send") {
            marks.push(Probed::Send(at, field(fields, "fd")));
        }
    }
    Some((exec?, marks))
}

/// The times of DRM's marks in `trace`, by any process, in microseconds
/// from `exec` on: the atomic commits' calls, their returns, and the
/// page flips' events delivered.
fn drm_marks(trace: &str, exec: i64) -> [Vec<i64>; 3] {
    [
        "atomic_commit",
        "atomic_committed",
        "drm_vblank_event_delivered",
    ]
    .map(|event| {
        trace
            .lines()
            .filter_map(|line| traced(line, event).map(|(at, _)| at - exec))
            .filter(|at| *at >= 0)
            .collect()
    })
}

/// The phases of the start of the process `pid` running `program` in
/// `trace`, tracefs's `trace` file as read with [`PHASE_PROBES`] and
/// `sched_process_exec` recorded on the monotonic clock (`trace_clock`
/// `mono`), whose first frame was presented at `presented_us` of that
/// clock; none where its `execve` of `program` is not in the trace. Only
/// the process's main thread counts, from that `execve`, its last.
#[must_use]
pub fn phases(trace: &str, (pid, program): (i64, &str), presented_us: i64) -> Option<Phases> {
    let (exec, marks) = main_thread(trace, (pid, program))?;
    let opens: Vec<(i64, &str)> = marks
        .iter()
        .filter_map(|mark| match mark {
            Probed::Open(at, path) => Some((*at - exec, *path)),
            Probed::Connect(..) | Probed::Send(..) => None,
        })
        .collect();
    let first = |test: &dyn Fn(&str) -> bool| opens.iter().find(|(_, path)| test(path)).copied();
    let last =
        |test: &dyn Fn(&str) -> bool| opens.iter().rev().find(|(_, path)| test(path)).copied();
    let other = first(&|path| !library(path)).map(|(at, _)| at);
    let loaded = opens
        .iter()
        .take_while(|(at, _)| other.is_none_or(|other| *at < other))
        .last()
        .map(|(at, _)| *at);
    let connected = marks.iter().find_map(|mark| match mark {
        Probed::Connect(at, fd, path) if path.contains("wayland") => Some((*at - exec, *fd)),
        Probed::Open(..) | Probed::Connect(..) | Probed::Send(..) => None,
    });
    let render_node = first(&|path| path.starts_with("/dev/dri")).map(|(at, _)| at);
    let cache = |path: &str| path.contains("mesa_shader_cache");
    let from = render_node.or(connected.map(|(at, _)| at));
    let sends = marks
        .iter()
        .filter_map(|mark| match mark {
            Probed::Send(at, fd) if connected.is_some_and(|(_, wayland)| wayland == *fd) => {
                Some(*at - exec)
            }
            Probed::Open(..) | Probed::Connect(..) | Probed::Send(..) => None,
        })
        .filter(|at| from.is_some_and(|from| *at >= from) && *at <= presented_us - exec)
        .collect::<Vec<i64>>();
    let presented = presented_us - exec;
    let [atomics, returns, events] = drm_marks(trace, exec);
    let atomic = atomics.iter().rev().find(|at| **at <= presented).copied();
    let last_send = sends.last().copied().or(from);
    Some(Phases {
        loaded,
        wayland: connected.map(|(at, _)| at),
        font: first(&|path| {
            [".ttf", ".otf", ".ttc"]
                .iter()
                .any(|end| path.ends_with(end))
        })
        .map(|(at, _)| at),
        icons: first(&|path| path.contains("/icons/")).map(|(at, _)| at),
        driver: first(&|path| {
            library(path)
                && ["_dri.so", "libgallium", "libvulkan_"]
                    .iter()
                    .any(|part| path.contains(part))
        })
        .map(|(at, path)| (at, path.to_owned())),
        libraries: last(&library).map(|(at, _)| at),
        render_node,
        shader_cache: first(&cache)
            .zip(last(&cache))
            .map(|((from, _), (to, _))| (from, to)),
        atomics: atomics
            .iter()
            .filter(|at| last_send.is_some_and(|send| **at >= send) && **at <= presented)
            .count(),
        atomic: atomic.map(|at| (at, returns.iter().find(|done| **done >= at).copied())),
        flip: atomic.and_then(|at| events.iter().find(|event| **event >= at).copied()),
        sends,
        presented,
        opens: opens.len(),
    })
}

/// `us` microseconds in milliseconds to the tenth, `none` for none: how a
/// start's phases and figures are said, by the suites and by the hardware
/// harness alike.
#[must_use]
pub fn ms(us: Option<i64>) -> String {
    us.map_or_else(
        || "none".to_owned(),
        |us| {
            let sign = if us < 0 { "-" } else { "" };
            let us = us.unsigned_abs();
            format!("{sign}{}.{} ms", us / 1000, us % 1000 / 100)
        },
    )
}

impl fmt::Display for Phases {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "loaded {}, Wayland {}, first font {}, icons {}, driver {}{}, last library {}, \
             render node {}, shader cache {} to {}, messages to the compositor from the render \
             node on {}, the last {}, presented {}; atomic commits from the last message on {}, \
             the last called by the presentation {} and returned {}, its flip {}; {} files \
             opened",
            ms(self.loaded),
            ms(self.wayland),
            ms(self.font),
            ms(self.icons),
            ms(self.driver.as_ref().map(|(at, _)| *at)),
            self.driver
                .as_ref()
                .map_or_else(String::new, |(_, path)| format!(" ({path})")),
            ms(self.libraries),
            ms(self.render_node),
            ms(self.shader_cache.map(|(from, _)| from)),
            ms(self.shader_cache.map(|(_, to)| to)),
            self.sends.len(),
            ms(self.sends.last().copied()),
            ms(Some(self.presented)),
            self.atomics,
            ms(self.atomic.map(|(at, _)| at)),
            ms(self.atomic.and_then(|(_, done)| done)),
            ms(self.flip),
            self.opens
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_statistics::{Sample, Standing};
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        DESCRIPTOR_SLACK, FirstPresented, GUARD, Held, Leak, Load, Median, PSS_SLACK_KIB, Phases,
        Runs, Verdict, first_presented, judged, launched, launched_since, leaks, lost, phases,
    };

    /// Verifies: M22.32 (SP-23's host-load guard). Technique: boundary --
    /// the steal at a fiftieth of the processor time measured and a
    /// microsecond past it; partition -- the steal unread, no processor
    /// time measured. Oracle: specification -- the guard's partition into
    /// quiet, loaded and unknown in the module's noise model.
    #[test]
    fn a_run_is_quiet_loaded_or_of_unknown_load_by_what_the_host_stole_from_it() {
        let spent = Duration::from_millis(500);
        let stolen = |micros| Some(Duration::from_micros(micros));
        assert_eq!(GUARD.load(stolen(10_000), spent), Load::Quiet);
        assert_eq!(GUARD.load(stolen(0), spent), Load::Quiet);
        assert_eq!(GUARD.load(stolen(10_001), spent), Load::Loaded);
        assert_eq!(GUARD.load(None, spent), Load::Unknown);
        assert_eq!(GUARD.load(stolen(0), Duration::ZERO), Load::Unknown);
    }

    /// Verifies: M22.32 (SP-5's budgets judged by their median, SP-23).
    /// Technique: boundary -- the median at the budget and one under it;
    /// the sequence's upper end at the budget and one past it, its lower
    /// end at the budget and one under it. Oracle: specification -- the
    /// median within its budget, decisively where its 95 % confidence
    /// sequence is (`atomos_statistics::BudgetSequence`, decision 0343).
    #[test]
    fn a_gate_holds_where_the_median_of_its_runs_is_within_the_budget() {
        // Fifteen runs, in turn above their median and below it.
        let runs: [i64; 15] = [
            80, 70, 90, 60, 100, 50, 110, 40, 120, 30, 130, 20, 140, 10, 150,
        ];
        // The median of fifteen is the eighth in order, 80; the sequence
        // after them runs from 40 to 110. A budget at 110 or above is
        // decided within at the eighth run, the first eight all at it or
        // below it; one at 39 or below, above at the eighth likewise.
        let Verdict::Within(median, standing) = judged(&runs, 110) else {
            panic!("{}", judged(&runs, 110));
        };
        assert_eq!(
            median,
            Median {
                point: 80,
                lower: Some(40),
                upper: Some(110),
                decided_at: Some(8),
                runs: 15,
            }
        );
        assert_eq!(standing, Standing::Within);
        let undecided = Median {
            decided_at: None,
            ..median
        };
        assert_eq!(
            judged(&runs, 109),
            Verdict::Within(undecided, Standing::WithinNarrowly)
        );
        assert_eq!(
            judged(&runs, 80),
            Verdict::Within(undecided, Standing::WithinNarrowly)
        );
        assert_eq!(
            judged(&runs, 79).holds(),
            Some(false),
            "{}",
            judged(&runs, 79)
        );
        assert_eq!(
            judged(&runs, 40),
            Verdict::Above(undecided, Standing::AboveNarrowly)
        );
        assert_eq!(judged(&runs, 39), Verdict::Above(median, Standing::Above));
        assert_eq!(
            judged(&runs, 79).to_string(),
            "median 80 (above, not decisively; 95 % between 40 and 110)"
        );
        assert_eq!(
            judged(&runs, 110).to_string(),
            "median 80 (within, decided at run 8 of 15; 95 % between 40 and 110)"
        );
        assert_eq!(judged(&[], 1).holds(), None);
    }

    /// Verifies: M22.32 (SP-23: a run on a loaded host repeated, never
    /// judged). Technique: state transition -- quiet, loaded and unknown
    /// runs added until the runs end. Oracle: specification -- only quiet
    /// runs are judged; too few of them is undecided, neither green nor
    /// red, said with the others.
    #[test]
    fn quiet_runs_alone_are_judged_and_too_few_of_them_are_undecided() {
        let mut runs = Runs::default();
        runs.add(10, Load::Quiet);
        runs.add(1_000_000, Load::Loaded);
        runs.add(1_000_000, Load::Unknown);
        runs.add(20, Load::Quiet);
        assert_eq!(runs.quiet(), [10, 20]);
        assert_eq!(runs.taken(), 4);
        assert!(!runs.ended(3, 5));
        assert!(runs.ended(2, 5));
        assert!(runs.ended(3, 4));
        let verdict = runs.verdict(15, 3);
        assert_eq!(
            verdict,
            Verdict::Undecided {
                quiet: 2,
                loaded: 1,
                unknown: 1
            }
        );
        assert_eq!(verdict.holds(), None);
        assert_eq!(
            verdict.to_string(),
            "undecided: 2 quiet run(s), 1 on a loaded host, 1 whose load was unknown"
        );
        runs.add(30, Load::Quiet);
        assert_eq!(runs.verdict(20, 3).holds(), Some(true));
        assert_eq!(runs.verdict(19, 3).holds(), Some(false));
    }

    /// Verifies: M22.32 (SP-5's starts judged by their median, SP-23).
    /// Technique: boundary -- recorded samples: the calculator's fifteen
    /// first quiet warm starts of measurement 0380's run on build18, in two
    /// groups (317 to 368 ms and 467 to 654 ms of processor time), judged
    /// at their median and a microsecond under it, at the sequence's ends,
    /// and with one and two slower samples more. Oracle: specification --
    /// the median by Hyndman and Fan's eighth definition, the eighth of
    /// fifteen and midway between the eighth and the ninth of sixteen, and
    /// its 95 % confidence sequence in the order the runs ran.
    #[test]
    fn the_calculator_s_recorded_starts_are_judged_by_their_median_and_not_by_their_slow_group() {
        let recorded: [i64; 15] = [
            653_788, 467_115, 326_849, 317_544, 466_529, 542_804, 514_688, 323_529, 316_898,
            324_191, 358_493, 330_613, 351_826, 336_258, 367_652,
        ];
        let Verdict::Within(median, standing) = judged(&recorded, 351_826) else {
            panic!("{}", judged(&recorded, 351_826));
        };
        assert_eq!(
            (median.point, median.lower, median.upper, median.decided_at),
            (351_826, Some(317_544), Some(542_804), None)
        );
        assert_eq!(standing, Standing::WithinNarrowly);
        assert_eq!(judged(&recorded, 351_825).holds(), Some(false));
        // Decided only at the sequence's ends: the slow group keeps it
        // from deciding a bound between them, never moves the median.
        assert_eq!(
            judged(&recorded, 542_804),
            Verdict::Within(
                Median {
                    decided_at: Some(13),
                    ..median
                },
                Standing::Within
            )
        );
        assert_eq!(
            judged(&recorded, 542_803),
            Verdict::Within(median, Standing::WithinNarrowly)
        );
        assert_eq!(
            judged(&recorded, 317_544),
            Verdict::Above(median, Standing::AboveNarrowly)
        );
        assert_eq!(
            judged(&recorded, 317_543),
            Verdict::Above(
                Median {
                    decided_at: Some(8),
                    ..median
                },
                Standing::Above
            )
        );
        // One slower sample more moves the median by half the step from
        // the eighth to the ninth, 351826 to 358493, not toward itself.
        let mut slower = recorded.to_vec();
        slower.push(653_788);
        assert_eq!(
            judged(&slower, 355_160).holds(),
            Some(true),
            "the median of sixteen is 355159.5: {}",
            judged(&slower, 355_160)
        );
        assert_eq!(judged(&slower, 355_159).holds(), Some(false));
        slower.push(653_788);
        assert_eq!(judged(&slower, 358_493).holds(), Some(true));
        assert_eq!(judged(&slower, 358_492).holds(), Some(false));
    }

    /// Verifies: M22.32 (desktop-quality SP-5's start, read from the
    /// compositor's record). Technique: partition -- the fixture's line as
    /// the console carries it, a process unknown, a processor time unread,
    /// another line. Oracle: specification -- the compositor's line, held to
    /// the same fixture by the compositor's own test.
    #[test]
    fn a_first_presentation_is_read_from_the_compositor_s_line_and_no_other() {
        let fixture =
            include_str!("../../atomos-compositor/data/first-presentation.said").trim_end();
        assert_eq!(
            first_presented(&format!("[   12.345678] atomos-compositor[812]: {fixture}")),
            Some(FirstPresented {
                pid: 1234,
                application: "org.example.App".to_owned(),
                at_us: 5_678_901,
                processor_us: 234_567,
            })
        );
        assert_eq!(
            first_presented(
                "a window was first presented: process unknown, application unnamed, at 7 us, \
                 its processor time unknown"
            ),
            None
        );
        assert_eq!(
            first_presented(
                "a window was first presented: process 9, application unnamed, at 7 us, its \
                 processor time unread: ESRCH"
            ),
            None
        );
        assert_eq!(first_presented("a window was shown"), None);
    }

    /// Verifies: M22.32 (desktop-quality SE-3's launch request to
    /// `execve`). Technique: partition -- the launcher's `execve` and the
    /// app's, systemd's executor's `execve` of the same process before the
    /// app's, another launcher's before and after, another process's, the
    /// app's missing, the order reversed.
    /// Oracle: specification -- tracefs's `sched_process_exec` line, its
    /// time in seconds to the microsecond.
    #[test]
    fn a_launch_runs_from_the_launcher_s_execve_to_the_app_s_own() {
        let trace = "# tracer: nop\n\
            #\n\
            #           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION\n\
            #              | |         |   |||||     |         |\n\
            \x20         busctl-690     [001] .....  1233.000000: sched_process_exec: filename=/usr/bin/busctl pid=690 old_pid=690\n\
            \x20         busctl-700     [001] .....  1234.500000: sched_process_exec: filename=/usr/bin/busctl pid=700 old_pid=700\n\
            \x20        systemd-701     [000] .....  1234.509000: sched_process_exec: filename=/usr/lib/systemd/systemd-executor pid=701 old_pid=701\n\
            \x20  (sd-executor)-701     [000] .....  1234.512345: sched_process_exec: filename=/usr/bin/atomos-calculator pid=701 old_pid=701\n\
            \x20         busctl-702     [001] .....  1235.000000: sched_process_exec: filename=/usr/bin/busctl pid=702 old_pid=702\n";
        let calculator = "/usr/bin/atomos-calculator";
        assert_eq!(
            launched(trace, "/usr/bin/busctl", (701, calculator)),
            Some(12_345)
        );
        assert_eq!(launched(trace, "/usr/bin/busctl", (703, calculator)), None);
        assert_eq!(launched(trace, "/usr/bin/gdbus", (701, calculator)), None);
        assert_eq!(
            launched(trace, "/usr/bin/busctl", (700, "/usr/bin/busctl")),
            Some(0)
        );
        // The app's own execve lost: systemd's executor's is not it.
        assert_eq!(
            launched(trace, "/usr/bin/busctl", (701, "/usr/bin/atomos-files")),
            None
        );
        let reversed = "  x-701 [000] ..... 1.000000: sched_process_exec: filename=/usr/bin/a pid=701 old_pid=701\n\
            \x20 busctl-9 [000] ..... 2.000000: sched_process_exec: filename=/usr/bin/busctl pid=9 old_pid=9\n";
        assert_eq!(
            launched(reversed, "/usr/bin/busctl", (701, "/usr/bin/a")),
            None
        );
        assert_eq!(
            launched(
                "  x-1 [000] ..... 1.5: sched_process_exec: filename=/a pid=1 old_pid=1",
                "/a",
                (1, "/a")
            ),
            None
        );
    }

    /// Verifies: M0.142 (SE-3's launch request to `execve` where the
    /// hardware harness's own request to the service manager is it).
    /// Technique: boundary -- the request before the app's last `execve`,
    /// at it and a microsecond after it; partition -- the process missing.
    /// Oracle: specification -- the `sched_process_exec` events
    /// [`launched`] reads, its time in seconds to the microsecond.
    #[test]
    fn a_launch_from_a_request_runs_to_the_app_s_own_execve() {
        let trace = "  (sd-executor)-701 [000] ..... 1234.509000: sched_process_exec: filename=/usr/lib/systemd/systemd-executor pid=701 old_pid=701\n\
            \x20 (sd-executor)-701 [000] ..... 1234.512345: sched_process_exec: filename=/usr/bin/atomos-calculator pid=701 old_pid=701\n";
        let calculator = "/usr/bin/atomos-calculator";
        assert_eq!(
            launched_since(trace, 1_234_500_000, (701, calculator)),
            Some(12_345)
        );
        assert_eq!(
            launched_since(trace, 1_234_512_345, (701, calculator)),
            Some(0)
        );
        assert_eq!(
            launched_since(trace, 1_234_512_346, (701, calculator)),
            None
        );
        assert_eq!(launched_since(trace, 0, (702, calculator)), None);
        // The app's own execve lost: the executor's is no launch.
        let executor = trace.lines().next().expect("the executor's execve");
        assert_eq!(launched_since(executor, 0, (701, calculator)), None);
    }

    /// Verifies: M0.142 (a start's phases judged only from a trace that
    /// lost nothing). Technique: partition -- every event kept, some
    /// overwritten, a loss the kernel said while the trace was read, a CPU's
    /// buffer that started late, no account. Oracle: specification --
    /// tracefs's header and its words of a loss (`kernel/trace/trace.c`,
    /// Linux 6.12).
    #[test]
    fn a_trace_s_lost_events_are_those_overwritten_and_those_the_kernel_said() {
        let account = |kept: u32, written: u32| {
            format!(
                "# tracer: nop\n#\n# entries-in-buffer/entries-written: {kept}/{written}   #P:12\n#\n"
            )
        };
        assert_eq!(lost(&account(25, 25)), Some(0));
        assert_eq!(lost(&account(20, 25)), Some(5));
        assert_eq!(
            lost(&format!(
                "{}CPU:2 [LOST 31 EVENTS]\n##### CPU 3 buffer started ####\n",
                account(25, 25)
            )),
            Some(2)
        );
        assert_eq!(
            lost(
                "# tracer: nop\n  x-1 [000] ..... 1.000000: sched_process_exec: filename=/a pid=1 old_pid=1\n"
            ),
            None
        );
    }

    /// A line of tracefs's `trace` of the probe `event` with `fields`.
    fn probed(task: &str, at: &str, event: &str, fields: &str) -> String {
        format!("  {task} [000] d.... {at}: {event}: (__x64_sys_x+0x0/0x80) {fields}\n")
    }

    /// The trace of a calculator's start: process 701's `execve`s, its main
    /// thread's marks and another thread's, and the compositor's commits.
    fn calculator_started() -> String {
        let app = "atomos-calculat-701";
        let compositor = "atomos-composit-512";
        let open =
            |at: &str, path: &str| probed(app, at, "start_open", &format!("name=\"{path}\""));
        [
            "# tracer: nop\n".to_owned(),
            "  (sd-executor)-701 [000] ..... 1000.010000: sched_process_exec: filename=/usr/lib/systemd/systemd-executor pid=701 old_pid=701\n".to_owned(),
            probed("(sd-executor)-701", "1000.011000", "start_open", "name=\"/etc/passwd\""),
            "  (sd-executor)-701 [000] ..... 1000.012000: sched_process_exec: filename=/usr/bin/atomos-calculator pid=701 old_pid=701\n".to_owned(),
            open("1000.012100", "/etc/ld.so.cache"),
            open("1000.015000", "/lib/x86_64-linux-gnu/libgtk-4.so.1"),
            open("1000.020000", "/usr/share/locale/locale.alias"),
            probed("pool-spawner-702", "1000.030000", "start_open", "name=\"/usr/share/fonts/a.ttf\""),
            probed(app, "1000.060000", "start_connect", "fd=5 path=\"/run/user/1000/wayland-0\""),
            probed(app, "1000.061000", "start_connect", "fd=6 path=\"/run/user/1000/bus\""),
            probed(app, "1000.062000", "start_send", "fd=5"),
            open("1000.100000", "/usr/share/icons/Adwaita/index.theme"),
            open("1000.170000", "/lib/x86_64-linux-gnu/libgallium-25.0.7.so"),
            open("1000.200000", "/dev/dri/renderD128"),
            open("1000.205000", "/home/ada/.cache/mesa_shader_cache_db/index"),
            open("1000.210000", "/lib/x86_64-linux-gnu/libGLESv2.so.2"),
            open("1000.300000", "/usr/share/fonts/opentype/cantarell/Cantarell-VF.otf"),
            open("1000.400000", "/home/ada/.cache/mesa_shader_cache_db/part0/mesa_cache.db"),
            probed(app, "1000.410000", "start_send", "fd=6"),
            probed(app, "1000.452000", "start_send", "fd=5"),
            probed(app, "1000.600000", "start_send", "fd=5"),
            probed(compositor, "1000.010000", "atomic_commit", "flags=0x302"),
            probed(compositor, "1000.300000", "atomic_commit", "flags=0x302"),
            probed(compositor, "1000.305000", "drm_vblank_event_delivered", "crtc=0"),
            probed(compositor, "1000.460000", "atomic_commit", "flags=0x302"),
            probed(compositor, "1000.470000", "atomic_committed", "result=0"),
            probed(compositor, "1000.560000", "drm_vblank_event_delivered", "crtc=0"),
            probed(compositor, "1000.580000", "atomic_commit", "flags=0x302"),
        ]
        .concat()
    }

    /// Verifies: M22.32 (a start's phases beside its figures). Technique:
    /// partition -- the main thread's opens, connections and sends after
    /// its last `execve`, another thread's open, the executor's open before
    /// the `execve`, a library, a file that is none, the render node, the
    /// shader cache's first and last file, another socket's send, a send
    /// before the render node and after the presentation, the process
    /// missing; the compositor's atomic commits and DRM's events before the
    /// `execve`, before and after the last message, and after the
    /// presentation; boundary -- no render node, a quote not closed, a
    /// socket field empty, a presentation before the `execve`, no commit. Oracle:
    /// specification -- tracefs's `kprobe` line, the probes' own fields.
    #[test]
    fn a_start_s_phases_are_its_main_thread_s_marks_from_its_last_execve() {
        let trace = calculator_started();
        let calculator = "/usr/bin/atomos-calculator";
        let started = phases(&trace, (701, calculator), 1_000_574_000).expect("the start's phases");
        assert_eq!(
            started,
            Phases {
                loaded: Some(3000),
                wayland: Some(48_000),
                font: Some(288_000),
                icons: Some(88_000),
                driver: Some((
                    158_000,
                    "/lib/x86_64-linux-gnu/libgallium-25.0.7.so".to_owned()
                )),
                libraries: Some(198_000),
                render_node: Some(188_000),
                shader_cache: Some((193_000, 388_000)),
                sends: vec![440_000],
                presented: 562_000,
                atomics: 1,
                atomic: Some((448_000, Some(458_000))),
                flip: Some(548_000),
                opens: 10,
            }
        );
        assert_eq!(
            started.to_string(),
            "loaded 3.0 ms, Wayland 48.0 ms, first font 288.0 ms, icons 88.0 ms, driver 158.0 ms \
             (/lib/x86_64-linux-gnu/libgallium-25.0.7.so), last library 198.0 ms, render node \
             188.0 ms, shader cache 193.0 ms to 388.0 ms, messages to the compositor from the \
             render node on 1, the last 440.0 ms, presented 562.0 ms; atomic commits from the \
             last message on 1, the last called by the presentation 448.0 ms and returned 458.0 \
             ms, its flip 548.0 ms; 10 files opened"
        );
        assert_eq!(phases(&trace, (702, calculator), 1_000_574_000), None);
        // The app's own execve lost: the executor's before it is not the
        // start, and the phases are none rather than counted from it.
        let lost_execve = trace
            .lines()
            .filter(|line| !line.contains("filename=/usr/bin/atomos-calculator"))
            .collect::<Vec<&str>>()
            .join("\n");
        assert_eq!(phases(&lost_execve, (701, calculator), 1_000_574_000), None);
        let bare = [
            "  app-9 [000] ..... 5.000000: sched_process_exec: filename=/a pid=9 old_pid=9\n"
                .to_owned(),
            probed(
                "app-9",
                "5.001000",
                "start_connect",
                "fd=3 path=\"/run/user/1000/wayland-0",
            ),
            probed("app-9", "5.002000", "start_send", "fd=3"),
            probed("app-9", "5.002100", "start_send", "fd="),
        ]
        .concat();
        assert_eq!(
            phases(&bare, (9, "/a"), 5_002_500),
            Some(Phases {
                wayland: Some(1000),
                sends: vec![2000],
                presented: 2500,
                ..Phases::default()
            })
        );
        assert_eq!(
            phases(&bare, (9, "/a"), 4_999_000)
                .expect("the start's phases")
                .to_string(),
            "loaded none, Wayland 1.0 ms, first font none, icons none, driver none, last library \
             none, render node none, shader cache none to none, messages to the compositor from \
             the render node on 0, the last none, presented -1.0 ms; atomic commits from the last \
             message on 0, the last called by the presentation none and returned none, its flip \
             none; 0 files opened"
        );
    }

    /// Verifies: M22.32 (ST-5's crash cycle). Technique: boundary -- the
    /// descriptors two and three apart either way, the memory 1 MiB and a
    /// KiB more grown. Oracle: specification -- desktop-quality ST-5:
    /// descriptors the baseline's +- 2, PSS at most the baseline's + 1 MiB.
    #[test]
    fn a_crash_cycle_leaks_where_descriptors_or_memory_pass_st_5_s_slack() {
        let before = Held {
            descriptors: 40,
            pss_kib: 50_000,
        };
        let after = |descriptors, pss_kib| Held {
            descriptors,
            pss_kib,
        };
        assert_eq!(leaks(before, after(42, 51_024)), []);
        assert_eq!(leaks(before, after(38, 40_000)), []);
        assert_eq!(
            leaks(before, after(43, 51_025)),
            [
                Leak::Descriptors {
                    before: 40,
                    after: 43
                },
                Leak::Memory {
                    before_kib: 50_000,
                    after_kib: 51_025
                }
            ]
        );
        assert_eq!(
            leaks(before, after(37, 50_000))[0].to_string(),
            format!(
                "37 descriptors open after the cycle, 40 before: more than {DESCRIPTOR_SLACK} apart"
            )
        );
        assert_eq!(
            leaks(before, after(40, 60_000))[0].to_string(),
            format!(
                "60000 KiB proportional set size after the cycle, 50000 KiB before: grown by \
                 more than {PSS_SLACK_KIB} KiB"
            )
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.32 (SP-23). Technique: property -- any quiet
        /// values and budget. Oracle: invariant -- adding loaded runs
        /// changes nothing of the quiet runs' verdict, and a verdict the
        /// sequence did not decide holds exactly where the median is
        /// within the budget.
        #[test]
        fn an_undecided_verdict_holds_where_the_median_is_within_and_loaded_runs_change_none(
            values in proptest::collection::vec(0_i64..1_000_000, 1..60),
            budget in 0_i32..1_000_000,
            loaded in 0_usize..10,
        ) {
            let mut runs = Runs::default();
            for (index, value) in values.iter().enumerate() {
                runs.add(*value, Load::Quiet);
                if index < loaded {
                    runs.add(value.saturating_mul(100), Load::Loaded);
                }
            }
            let verdict = runs.verdict(i64::from(budget), values.len());
            prop_assert_eq!(verdict, judged(&values, i64::from(budget)));
            let (Verdict::Within(_, standing) | Verdict::Above(_, standing)) = verdict else {
                panic!("{verdict}");
            };
            if !standing.decided() {
                let median = Sample::of_integers(&values).expect("a sample").median();
                prop_assert_eq!(verdict.holds(), Some(median <= f64::from(budget)));
            }
            prop_assert_eq!(runs.quiet(), &values[..]);
            prop_assert!(runs.ended(values.len(), usize::MAX));
        }
    }
}
