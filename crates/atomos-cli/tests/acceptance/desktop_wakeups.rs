// SPDX-License-Identifier: Apache-2.0

//! What wakes on a desktop nobody touches, and what it draws: every
//! wakeup of every task over a rest, named by its program, its thread and
//! its source, and every frame the compositor puts on the screen in it --
//! read from the kernel's own trace, so that nothing of the desktop is
//! asked and the measure is the laptop's (the hardware harness's
//! `idle-lit`, its session's wakeups an hour) taken apart.
//!
//! **What is traced**, by the test daemon's `trace-rest` as root in the
//! guest, through the project's one recorder
//! (`atomos_frametrace::tracefs::Tracefs`), over one rest:
//! - `sched_waking`, in the waker's own context: which task was woken,
//!   and by which task, or by which timer's expiry where one expires on
//!   that processor at the time ([`Waker`]);
//! - `workqueue_execute_start`: the work each kernel worker runs, so that
//!   a wakeup a worker makes is named by its work's function, the one
//!   worker running one work at a time;
//! - the timers' expiries (`hrtimer_expire_*`, `timer_expire_*`) and the
//!   arming of every high-resolution timer a task arms (`hrtimer_start`,
//!   the idle task's ticks left out), so that a timer's wakeup is said
//!   with who armed it and for how long; a wakeup in an interrupt's
//!   context that is no timer's is the interrupt's, whichever task it came
//!   upon -- a task that runs the soft interrupts its own send raised, as
//!   a network socket's does on `local_bh_enable`, is so not named as the
//!   cause, which the desktop's own messages, over local sockets, never
//!   are;
//! - the interrupts by their handlers' names and the local timer's;
//! - the frame trace's probes ([`atomos_frametrace::tracefs::PROBES`]):
//!   each atomic commit that puts a framebuffer on a plane and succeeds,
//!   is a frame shown -- the same judge as the laptop's latency claims'
//!   idle baseline.
//!
//! Before the rest and after it the daemon reads every process's owner,
//! its control group and its threads' names from `/proc`: a process of the person's
//! is the session's, a kernel thread the kernel's, any other the system's
//! -- the harness's three classes. A task begun and ended within the rest,
//! which neither reading saw, is its forking task's (`sched_process_fork`,
//! traced): a thread its process's, a process its parent's class.
//!
//! **The rest** is the measure itself, a window of the guest's own clock
//! between two marks in the trace -- the daemon's trigger `rest` and the
//! recorder's stop -- not a wait for something: nothing happens at an
//! untouched desktop but what this counts.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use atomos_frametrace::line::{self, Line, Stamped};
use atomos_frametrace::marker::Marker;

use super::login::logged_in_as;

/// What starts every line this module prints.
const RESTED: &str = "RESTED";

/// The trigger whose mark opens the rest in the trace, as the daemon's
/// `trace-rest` writes it; the recorder's stop mark closes it.
const OPENED: &str = "rest";

/// The person whose session rests.
const PERSON: &str = "ada";

/// The atomic commit's flag of a commit that only tests a configuration
/// (`DRM_MODE_ATOMIC_TEST_ONLY`, `include/uapi/drm/drm_mode.h`).
const TEST_ONLY: u32 = 0x0100;

/// The compositor, as a process is named: `<name> (<unit>)`, its name cut
/// to the kernel's fifteen characters.
pub(crate) const COMPOSITOR: &str = "atomos-composit (";

/// The kernel's work that completes a non-blocking atomic commit and sends
/// the flip's event the compositor asked for (`drm_atomic_helper`'s
/// `commit_work`, in `drm_kms_helper`).
pub(crate) const FLIP_DONE: &str = "commit_work";

/// The most looks the compositor's frame record takes at one drop it said
/// (`atomos_compositor`'s frame record, roadmap M7.75), each by a timer of
/// the compositor's own, where the picture stands still after it: once what
/// waits could have filled half a second, once the late frame leaves the
/// second judged, and once the second of its recovery is over (block
/// restwakes, the coordinator's ruling of 2026-12-27: a frame flipped
/// 720 ms late at a turn of the bar's minute).
pub(crate) const RECORD_LOOKS: u64 = 3;

/// How far a sign of life of the compositor's watchdog may fall from half a
/// period after the one before it: the loop tells systemd as the turn the
/// timer woke begins, a little after the timer, and times the next tell from
/// then (5.000 to 5.001 s apart at rest on atomos-build24, 2026-12-30).
pub(crate) const WATCHDOG_SLACK: Duration = Duration::from_millis(50);

/// Half the time systemd watches the person's compositor for
/// (`atomos_config::schema::desktop::COMPOSITOR_WATCHDOG`, its unit's
/// `WatchdogSec=`): how often the compositor's loop tells systemd it lives,
/// from the loop itself, as `sd_watchdog_enabled(3)` asks.
pub(crate) fn watchdog_half() -> Duration {
    use atomos_config::schema::desktop::COMPOSITOR_WATCHDOG;

    let watched: u64 = COMPOSITOR_WATCHDOG
        .strip_suffix('s')
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or_else(|| panic!("the watchdog's time in seconds: {COMPOSITOR_WATCHDOG}"));
    Duration::from_secs(watched) / 2
}

/// A task's flag that it is a kernel thread (`PF_KTHREAD`,
/// `include/linux/sched.h`), in the ninth field of its `stat`.
const KERNEL_THREAD: u64 = 0x0020_0000;

/// One rest, read.
#[derive(Debug, Default)]
pub(crate) struct Rest {
    /// Its length on the trace's clock.
    pub(crate) lasted: Duration,
    /// Every wakeup in it, by the woken task's thread id: by whom or what.
    pub(crate) wakeups: Vec<(u32, Waker)>,
    /// When each wakeup was, from the rest's start, in the order of
    /// [`Rest::wakeups`].
    pub(crate) woken_at: Vec<Duration>,
    /// The tasks' names the trace gave them, by thread id, for tasks gone
    /// by the read of `/proc`.
    pub(crate) traced_names: BTreeMap<u32, String>,
    /// Every frame shown in it: the time from the rest's start, and the
    /// thread that committed it.
    pub(crate) frames: Vec<(Duration, u32)>,
    /// The interrupts by their handlers' names, the local timer's as
    /// `local timer`.
    pub(crate) interrupts: BTreeMap<String, u64>,
    /// The tasks as `/proc` said before and after the rest.
    pub(crate) tasks: Tasks,
    /// Each task the trace saw forked, by thread id: the task that forked
    /// it.
    pub(crate) forked: BTreeMap<u32, u32>,
    /// Whether the kernel lost events.
    pub(crate) lost: bool,
}

/// What woke a task.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Waker {
    /// A timer that expired: its function, the thread that armed it where
    /// the trace saw it armed, and for how long, in milliseconds.
    Timer {
        /// Its function, as the kernel names it: `hrtimer_wakeup` for a
        /// sleep's or a wait's timeout, `timerfd_tmrproc` for a timerfd,
        /// `process_timeout` for the timer wheel's.
        function: String,
        /// The thread that armed it.
        armed_by: Option<u32>,
        /// How long before its expiry it was armed.
        after_ms: Option<u64>,
    },
    /// Another task: a message it wrote, a lock it let go, an event it
    /// signalled.
    Task(u32),
    /// A kernel worker, by the work it ran: its function, as the kernel
    /// names it (`drm_atomic_helper_commit_work` for a commit's tail), and
    /// the worker's thread.
    Work {
        /// The work's function.
        function: String,
        /// The worker's thread.
        by: u32,
    },
    /// An interrupt, outside any timer and any task.
    Interrupt,
}

/// The machine's processes and threads after the rest.
#[derive(Debug, Default)]
pub(crate) struct Tasks {
    /// The person's user id.
    pub(crate) person: u32,
    /// The guest's wall clock in seconds just before the rest's mark and
    /// just before its stop's.
    pub(crate) clock: (u64, u64),
    /// Each thread's process and name, by thread id.
    pub(crate) threads: BTreeMap<u32, (u32, String)>,
    /// Each process's class and where it runs, by process id.
    pub(crate) processes: BTreeMap<u32, ProcessRecord>,
}

/// A process as `/proc` said it around the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessRecord {
    /// Its main thread's name.
    pub(crate) name: String,
    /// Its class.
    pub(crate) class: Class,
    /// The last part of its control group: its unit or scope.
    pub(crate) unit: String,
}

/// The hardware harness's three classes of a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Class {
    /// The person's.
    Session,
    /// The system's.
    System,
    /// A kernel thread.
    Kernel,
}

/// One rest of `rest` on the machine reached through `port` as root by
/// `root`'s key, traced by the test daemon and read.
pub(crate) fn rested(port: u16, root: &Path, rest: Duration) -> Rest {
    let (ran, said) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "{} trace-rest {} {PERSON}",
            atomos_config::expectations::reading::TESTD,
            rest.as_secs()
        ),
    );
    assert!(ran, "the rest could not be traced:\n{}", tail_of(&said));
    rest_from(&said)
}

/// The drops the compositor's frame record said in `rest` on the machine
/// reached through `port` as root by `root`'s key: its `frame-rate-fell`
/// records in the journal between the wall clock's seconds before and after
/// the rest. Asked after a rest, not between two, as [`jobs`] is.
pub(crate) fn drops_said(port: u16, root: &Path, rest: &Rest) -> u64 {
    let (before, after) = rest.tasks.clock;
    let id = atomos_journal::message::id(&atomos_journal::message::compositor::FRAME_RATE_FELL);
    let (ran, said) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "journalctl --no-pager --quiet --output=cat --output-fields=MESSAGE_ID \
             --since=@{before} --until=@{} MESSAGE_ID={id}",
            after + 1
        ),
    );
    assert!(
        ran,
        "the frame record's drops could not be read:\n{}",
        tail_of(&said)
    );
    u64::try_from(said.lines().filter(|line| line.trim() == id).count()).unwrap_or(u64::MAX)
}

/// The system manager's jobs under way on the machine reached through
/// `port` as root by `root`'s key, as `systemctl list-jobs` says them: one
/// waiting keeps the manager's timer of its progress going. Asked after a
/// rest, not between two: each login is a session the login manager's
/// clients hear of.
pub(crate) fn jobs(port: u16, root: &Path) -> Vec<String> {
    let (ran, jobs) = logged_in_as("root", port, root, "systemctl list-jobs --no-pager");
    assert!(ran, "the system manager's jobs could not be read:\n{jobs}");
    jobs.lines().map(str::to_owned).collect()
}

/// The last lines of `said`, for a failure.
fn tail_of(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

/// The rest `said`, `trace-rest`'s output, says.
fn rest_from(said: &str) -> Rest {
    let (head, trace) = said
        .split_once("\nTRACE\n")
        .unwrap_or_else(|| panic!("no trace was read:\n{}", tail_of(said)));
    let mut rest = Rest {
        tasks: tasks(head),
        ..Rest::default()
    };
    read_trace(trace, &mut rest);
    rest
}

/// The tasks `head`, `trace-rest`'s lines before the trace, says.
fn tasks(head: &str) -> Tasks {
    let mut tasks = Tasks::default();
    let mut kernel = Vec::new();
    for line in head.lines() {
        if let Some(before) = line.strip_prefix("BEFORE ") {
            tasks.clock.0 = before
                .trim()
                .parse()
                .expect("the wall clock before the rest");
        } else if let Some(after) = line.strip_prefix("AFTER ") {
            tasks.clock.1 = after.trim().parse().expect("the wall clock after the rest");
        } else if let Some(person) = line.strip_prefix("PERSON ") {
            tasks.person = person.trim().parse().expect("the person's user id");
        } else if let Some(process) = line.strip_prefix("PROCESS ") {
            let mut fields = process.splitn(3, ' ');
            let (Some(pid), Some(uid)) = (fields.next(), fields.next()) else {
                continue;
            };
            let (Ok(pid), Ok(uid)) = (pid.parse::<u32>(), uid.parse::<u32>()) else {
                continue;
            };
            let unit = fields
                .next()
                .and_then(|group| group.trim().rsplit('/').next())
                .unwrap_or_default()
                .to_owned();
            let class = if uid == tasks.person {
                Class::Session
            } else {
                Class::System
            };
            tasks.processes.insert(
                pid,
                ProcessRecord {
                    name: String::new(),
                    class,
                    unit,
                },
            );
        } else if let Some(task) = line.strip_prefix("TASK ") {
            let Some((pid, stat)) = task.split_once(' ') else {
                continue;
            };
            let (Ok(pid), Some((tid, rest))) = (pid.parse::<u32>(), stat.split_once(" (")) else {
                continue;
            };
            let Some((name, fields)) = rest.rsplit_once(") ") else {
                continue;
            };
            let Ok(tid) = tid.parse::<u32>() else {
                continue;
            };
            let flags = fields
                .split(' ')
                .nth(6)
                .and_then(|flags| flags.parse::<u64>().ok())
                .unwrap_or_default();
            if flags & KERNEL_THREAD != 0 {
                kernel.push(pid);
            }
            if tid == pid
                && let Some(process) = tasks.processes.get_mut(&pid)
            {
                name.clone_into(&mut process.name);
            }
            tasks.threads.insert(tid, (pid, name.to_owned()));
        }
    }
    for pid in kernel {
        if let Some(process) = tasks.processes.get_mut(&pid) {
            process.class = Class::Kernel;
        }
    }
    tasks
}

/// A timer the trace saw armed: when, until when, by which thread.
struct Armed {
    /// When it was armed, on the trace's clock.
    at_ns: i64,
    /// When it expires, on its own clock.
    expires_ns: i64,
    /// The thread that armed it.
    by: u32,
}

/// The value of `key` in an event's `text`: `key=value`, up to the next
/// space.
fn event_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.split(' ')
        .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
}

/// `trace` read into `rest`.
fn read_trace(trace: &str, rest: &mut Rest) {
    let (opening, closing) = (
        Marker::Trigger(OPENED.to_owned()).line(),
        Marker::Stop.line(),
    );
    let mut opened: Option<i64> = None;
    let mut closed: Option<i64> = None;
    let mut armed: BTreeMap<String, Armed> = BTreeMap::new();
    // The timers expiring on each processor, innermost last.
    let mut expiring: BTreeMap<u32, Vec<Waker>> = BTreeMap::new();
    // Each thread's commit under way: whether it is no test, and whether
    // it put a framebuffer on a plane.
    let mut committing: BTreeMap<u32, (bool, bool)> = BTreeMap::new();
    // The work each kernel worker runs now, by its thread id.
    let mut working: BTreeMap<u32, String> = BTreeMap::new();
    for text in trace.lines() {
        let event = match line::read(text) {
            Ok(Line::Event(event)) => event,
            Ok(Line::Loss) => {
                rest.lost = true;
                continue;
            }
            Ok(Line::Account { kept, written }) => {
                rest.lost |= kept < written;
                continue;
            }
            // A kernel stack's frame: no trace this reads asks for stacks.
            Ok(Line::Blank | Line::Header | Line::Frame(_)) => continue,
            Err(why) => panic!("a line of the trace does not read: {why}: {text}"),
        };
        if event.name == "tracing_mark_write" {
            if event.text.trim() == opening {
                opened = Some(event.time_ns);
            } else if event.text.trim() == closing {
                closed = Some(event.time_ns);
            }
            continue;
        }
        let within = opened.is_some() && closed.is_none();
        timers(&event, &mut armed, &mut expiring);
        match event.name {
            "sched_process_fork" => {
                if let Some((parent, child)) = fork_of(event.text) {
                    rest.forked.insert(child, parent);
                }
            }
            "sched_waking" if within => {
                if let Some((woken, name)) = target_of_waking(event.text) {
                    rest.traced_names.entry(woken).or_insert(name);
                    let source = expiring
                        .get(&event.cpu)
                        .and_then(|timers| timers.last().cloned())
                        .unwrap_or_else(|| {
                            if event.pid == 0 || event.in_interrupt() {
                                Waker::Interrupt
                            } else if let Some(function) = working.get(&event.pid) {
                                Waker::Work {
                                    function: function.clone(),
                                    by: event.pid,
                                }
                            } else {
                                Waker::Task(event.pid)
                            }
                        });
                    rest.traced_names
                        .entry(event.pid)
                        .or_insert_with(|| event.task.to_owned());
                    rest.wakeups.push((woken, source));
                    let from = opened.map_or(0, |start| event.time_ns - start);
                    rest.woken_at.push(Duration::from_nanos(
                        u64::try_from(from).unwrap_or_default(),
                    ));
                }
            }
            "workqueue_execute_start" => {
                if let Some((_, function)) = event.text.split_once("function ") {
                    working.insert(event.pid, function.trim().to_owned());
                }
            }
            "irq_handler_entry" if within => {
                let name = event_value(event.text, "name")
                    .unwrap_or("unnamed")
                    .to_owned();
                *rest.interrupts.entry(name).or_default() += 1;
            }
            "local_timer_entry" if within => {
                *rest.interrupts.entry("local timer".to_owned()).or_default() += 1;
            }
            "atomic_commit" | "plane_framebuffer" | "atomic_committed" => {
                frame_shown(&event, opened.filter(|_| within), &mut committing, rest);
            }
            _ => {}
        }
    }
    let (Some(opened), Some(closed)) = (opened, closed) else {
        panic!("the rest's marks are not in the trace: the trace overran or was not read");
    };
    rest.lasted = Duration::from_nanos(u64::try_from(closed - opened).unwrap_or_default());
}

/// The frame `event` shows, if any: a commit that is no test and puts a
/// framebuffer on a plane, kept in `committing` until it is done, and
/// counted in `rest` where it succeeded within the rest, which began at
/// `rest_began`.
fn frame_shown(
    event: &Stamped<'_>,
    rest_began: Option<i64>,
    committing: &mut BTreeMap<u32, (bool, bool)>,
    rest: &mut Rest,
) {
    match event.name {
        "atomic_commit" => {
            let flags = event_value(event.text, "flags")
                .and_then(|flags| u32::from_str_radix(flags.trim_start_matches("0x"), 16).ok())
                .unwrap_or(TEST_ONLY);
            committing.insert(event.pid, (flags & TEST_ONLY == 0, false));
        }
        "plane_framebuffer" => {
            let framebuffer = event_value(event.text, "framebuffer").unwrap_or("0x0");
            if let Some(commit) = committing.get_mut(&event.pid) {
                commit.1 |= !framebuffer
                    .trim_start_matches("0x")
                    .trim_start_matches('0')
                    .is_empty();
            }
        }
        "atomic_committed" => {
            let shown = committing.remove(&event.pid) == Some((true, true))
                && event_value(event.text, "result") == Some("0");
            if let (true, Some(start)) = (shown, rest_began) {
                let from = u64::try_from(event.time_ns - start).unwrap_or_default();
                rest.frames.push((Duration::from_nanos(from), event.pid));
            }
        }
        _ => {}
    }
}

/// The timers `event` arms or expires, kept in `armed` and `expiring`.
fn timers(
    event: &Stamped<'_>,
    armed: &mut BTreeMap<String, Armed>,
    expiring: &mut BTreeMap<u32, Vec<Waker>>,
) {
    match event.name {
        "hrtimer_start" => {
            if let (Some(timer), Some(expires)) = (
                event_value(event.text, "hrtimer"),
                event_value(event.text, "expires").and_then(|at| at.parse::<i64>().ok()),
            ) {
                armed.insert(
                    timer.to_owned(),
                    Armed {
                        at_ns: event.time_ns,
                        expires_ns: expires,
                        by: event.pid,
                    },
                );
            }
        }
        "hrtimer_expire_entry" | "timer_expire_entry" => {
            let key = if event.name == "hrtimer_expire_entry" {
                "hrtimer"
            } else {
                "timer"
            };
            let timer = event_value(event.text, key).unwrap_or_default();
            let function = event_value(event.text, "function")
                .unwrap_or("unnamed")
                .to_owned();
            let known = armed.get(timer);
            let after_ms = known
                .map(|armed| armed.expires_ns - armed.at_ns)
                .filter(|after| (0..3_600_000_000_000).contains(after))
                .and_then(|after| u64::try_from(after / 1_000_000).ok());
            expiring.entry(event.cpu).or_default().push(Waker::Timer {
                function,
                armed_by: known.map(|armed| armed.by),
                after_ms,
            });
        }
        "hrtimer_expire_exit" | "timer_expire_exit" => {
            if let Some(timers) = expiring.get_mut(&event.cpu) {
                timers.pop();
            }
        }
        _ => {}
    }
}

/// The forking task and the task forked, by their thread ids, of `text`,
/// a `sched_process_fork`'s own text: `comm=<name> pid=<id>
/// child_comm=<name> child_pid=<id>`, a name holding spaces as it may.
fn fork_of(text: &str) -> Option<(u32, u32)> {
    let (rest, child) = text.rsplit_once(" child_pid=")?;
    let (parent, _) = rest.rsplit_once(" child_comm=")?;
    let (_, parent) = parent.rsplit_once(" pid=")?;
    Some((parent.trim().parse().ok()?, child.trim().parse().ok()?))
}

/// The task `text`, a `sched_waking`'s own text, wakes: its thread id and
/// name. A name may hold spaces (`dconf worker`), so it is all before the
/// last ` pid=`.
fn target_of_waking(text: &str) -> Option<(u32, String)> {
    let (name, rest) = text.strip_prefix("comm=")?.rsplit_once(" pid=")?;
    let tid = rest.split(' ').next()?.parse().ok()?;
    Some((tid, name.to_owned()))
}

impl Rest {
    /// A thread's process's name and class, and the thread's name: from
    /// `/proc`, or for a task that neither reading saw, its forking task's
    /// process and class and the trace's name for it. A task no reading
    /// saw and no fork in the trace began -- one ended before the rest
    /// opened -- is the system's, said as gone.
    fn whose(&self, tid: u32) -> (String, Class, String) {
        if let Some((process, class, thread)) = self.seen(tid) {
            return (process, class, thread);
        }
        let name = self
            .traced_names
            .get(&tid)
            .cloned()
            .unwrap_or_else(|| format!("task {tid}"));
        // The forks back to a task a reading saw: no longer a chain than
        // the tasks the trace saw forked, which a reused thread id could
        // otherwise turn into a ring.
        let mut forker = self.forked.get(&tid);
        for _ in 0..self.forked.len() {
            let Some(parent) = forker else { break };
            if let Some((process, class, _)) = self.seen(*parent) {
                return (process, class, format!("{name} (forked)"));
            }
            forker = self.forked.get(parent);
        }
        (format!("{name} (gone)"), Class::System, name)
    }

    /// A thread's process's name and class, and the thread's name, where a
    /// reading of `/proc` saw it.
    fn seen(&self, tid: u32) -> Option<(String, Class, String)> {
        let (pid, thread) = self.tasks.threads.get(&tid)?;
        let process = self.tasks.processes.get(pid)?;
        Some((
            format!("{} ({})", process.name, process.unit),
            process.class,
            thread.clone(),
        ))
    }

    /// `source`, said: a timer with its function, its armer and its time,
    /// or the waking task's process and thread.
    fn said(&self, source: &Waker) -> String {
        match source {
            Waker::Timer {
                function,
                armed_by,
                after_ms,
            } => {
                let by = armed_by.map_or_else(
                    || "armed before the rest".to_owned(),
                    |tid| {
                        let (process, _, thread) = self.whose(tid);
                        format!("armed by {process} {thread}")
                    },
                );
                let after = after_ms.map_or_else(String::new, |ms| format!(" for {ms} ms"));
                format!("timer {function} {by}{after}")
            }
            Waker::Task(tid) => {
                let (process, _, thread) = self.whose(*tid);
                format!("task {process} {thread}")
            }
            Waker::Work { function, by } => {
                let (process, _, thread) = self.whose(*by);
                format!("work {function} of {process} {thread}")
            }
            Waker::Interrupt => "an interrupt".to_owned(),
        }
    }

    /// The turns of the wall clock's minute within the rest, as the guest's
    /// clock read around it: those the bar's clock shows, each one frame.
    /// A turn in the second before the rest is counted too: its frame and
    /// the answers to it, which take well under a second, may fall within
    /// the rest. So a turn just outside it may be counted once more, and
    /// none within it is missed.
    pub(crate) fn turns(&self) -> u64 {
        let (before, after) = self.tasks.clock;
        (after / 60).saturating_sub(before.saturating_sub(1) / 60)
    }

    /// The turns [`Rest::turns`] counted within a second of the rest's
    /// edges, whose frames may lie outside it: one in the second before
    /// its mark, drawn before the rest; one in the second before its stop's
    /// mark, drawn after it. Nought, one or two.
    pub(crate) fn turns_at_its_edges(&self) -> u64 {
        let (before, after) = self.tasks.clock;
        u64::from(before > 0 && before % 60 == 0) + u64::from(after > 0 && after % 60 == 0)
    }

    /// The wakeups of each process of `class` in the rest, by its name and
    /// its unit: a process gone by the end of the rest by its task's name.
    pub(crate) fn by_process(&self, class: Class) -> BTreeMap<String, u64> {
        let mut counted = BTreeMap::new();
        for (tid, _) in &self.wakeups {
            let (process, of, _) = self.whose(*tid);
            if of == class {
                *counted.entry(process).or_default() += 1;
            }
        }
        counted
    }

    /// What woke the compositor in the rest beyond its causes, each said: at
    /// an untouched desktop it is woken by the bar's commit, once a turn of
    /// the minute, by the task of `bar`; and by the completion of the flip
    /// it asked for of each frame shown, once a frame, by the kernel's
    /// commit work ([`FLIP_DONE`]); where its frame record said `drops` in
    /// the rest ([`drops_said`]), by the record's looks at them, timers of
    /// its own, [`RECORD_LOOKS`] a drop at most -- matched to the drops it
    /// said, never told from their rhythm; where systemd watches it, every
    /// `watchdog` -- half the time watched ([`watchdog_half`]) -- by the
    /// timer of its loop that tells systemd it lives ([`Rest::watchdog_ticks`]);
    /// and by nothing else -- no other timer of its own, no other work, no
    /// other task. Judged by cause, not by count: how often it falls asleep
    /// between two of the kernel's events is the timing's (block restwakes; a
    /// run of e7cd0057ba was woken by a third worker in one turn and by none
    /// in another).
    ///
    /// The watchdog's wake is to go: queue/00-watchdogatrest has a loop that
    /// rested a whole half period tell systemd it rests, so that an untouched
    /// desktop's compositor wakes for no watchdog at all.
    pub(crate) fn compositor_beyond_its_causes(
        &self,
        bar: &str,
        turns: u64,
        drops: u64,
        watchdog: Option<Duration>,
    ) -> Vec<String> {
        let frames = u64::try_from(self.frames.len()).unwrap_or(u64::MAX);
        let (mut by_bar, mut by_flip) = (0_u64, 0_u64);
        let mut looks = Vec::new();
        let mut beyond = Vec::new();
        let ticks = watchdog.map_or_else(Vec::new, |half| self.watchdog_ticks(half));
        for (index, (tid, source)) in self.wakeups.iter().enumerate() {
            if !self.whose(*tid).0.starts_with(COMPOSITOR) || ticks.contains(&index) {
                continue;
            }
            match source {
                Waker::Task(waker) if self.whose(*waker).0.contains(bar) => by_bar += 1,
                Waker::Work { function, .. } if function.split(' ').next() == Some(FLIP_DONE) => {
                    by_flip += 1;
                }
                Waker::Timer {
                    armed_by: Some(armer),
                    ..
                } if drops > 0 && self.whose(*armer).0.starts_with(COMPOSITOR) => {
                    looks.push(self.said(source));
                }
                other => beyond.push(format!(
                    "the compositor woken by {}: nothing it asked for at an untouched desktop",
                    self.said(other)
                )),
            }
        }
        if by_bar > turns {
            beyond.push(format!(
                "the compositor woken {by_bar} times by the bar's commits in a rest its clock \
                 turned {turns} minutes in, one a turn allowed"
            ));
        }
        if by_flip > frames {
            beyond.push(format!(
                "the compositor woken {by_flip} times by the completions of the flips of \
                 {frames} frames shown, one a frame allowed"
            ));
        }
        let looked = u64::try_from(looks.len()).unwrap_or(u64::MAX);
        if looked > RECORD_LOOKS.saturating_mul(drops) {
            beyond.push(format!(
                "the compositor woken {looked} times by timers of its own in a rest in which \
                 its frame record said {drops} drops, {RECORD_LOOKS} looks a drop allowed: {}",
                looks.join("; ")
            ));
        }
        if let Some(half) = watchdog {
            let told = u64::try_from(ticks.len()).unwrap_or(u64::MAX);
            let allowed = u64::try_from(self.lasted.as_nanos() / half.as_nanos().max(1))
                .unwrap_or(u64::MAX)
                .saturating_add(1);
            if told > allowed {
                beyond.push(format!(
                    "the compositor woken {told} times by timers of its own half its watchdog's \
                     time of {} ms from another in a rest of {} ms, one a half period allowed",
                    half.as_millis(),
                    self.lasted.as_millis()
                ));
            }
        }
        beyond
    }

    /// The wakeups of the compositor, by their places in [`Rest::wakeups`],
    /// that are the signs of life its loop tells systemd every `half` of the
    /// time watched: each a timer of its loop's (`timerfd_tmrproc`), armed by
    /// the compositor -- or before the rest -- for at most `half`, which
    /// another such timer woke it [`WATCHDOG_SLACK`] at most from `half`
    /// before or after. Told by their period, the watchdog's own, and so the
    /// remainder of a wait another wake cut short is one of them too: the
    /// loop times each tell from the last, whatever woke it between.
    pub(crate) fn watchdog_ticks(&self, half: Duration) -> Vec<usize> {
        let timers: Vec<(usize, Duration)> = self
            .wakeups
            .iter()
            .zip(&self.woken_at)
            .enumerate()
            .filter(|(_, ((tid, source), _))| {
                self.whose(*tid).0.starts_with(COMPOSITOR)
                    && match source {
                        Waker::Timer {
                            function,
                            armed_by,
                            after_ms,
                        } => {
                            function == "timerfd_tmrproc"
                                && armed_by
                                    .is_none_or(|armer| self.whose(armer).0.starts_with(COMPOSITOR))
                                && after_ms.is_none_or(|ms| u128::from(ms) <= half.as_millis())
                        }
                        Waker::Task(_) | Waker::Work { .. } | Waker::Interrupt => false,
                    }
            })
            .map(|(index, (_, at))| (index, *at))
            .collect();
        timers
            .iter()
            .filter(|(_, at)| {
                timers
                    .iter()
                    .any(|(_, other)| other.abs_diff(*at).abs_diff(half) <= WATCHDOG_SLACK)
            })
            .map(|(index, _)| *index)
            .collect()
    }

    /// The wakeups of `class` an hour, at the rest's rate.
    pub(crate) fn an_hour(&self, class: Class) -> u64 {
        let count = self
            .wakeups
            .iter()
            .filter(|(tid, _)| self.whose(*tid).1 == class)
            .count();
        let nanos = self.lasted.as_nanos().max(1);
        u64::try_from(count as u128 * 3_600_000_000_000 / nanos).unwrap_or(u64::MAX)
    }

    /// Everything the rest holds, said on lines that start with [`RESTED`]
    /// and `what`: each class's wakeups an hour; each process's, the
    /// largest first, with each of its threads' and their sources; the
    /// interrupts; the frames.
    pub(crate) fn say(&self, what: &str) {
        println!(
            "{RESTED} {what}: {:.1} s, events lost: {}; wakeups an hour: session {}, system {}, kernel {}; frames {}",
            self.lasted.as_secs_f64(),
            self.lost,
            self.an_hour(Class::Session),
            self.an_hour(Class::System),
            self.an_hour(Class::Kernel),
            self.frames.len()
        );
        let mut by_process: BTreeMap<(Class, String), BTreeMap<String, BTreeMap<String, u64>>> =
            BTreeMap::new();
        for (tid, source) in &self.wakeups {
            let (process, class, thread) = self.whose(*tid);
            *by_process
                .entry((class, process))
                .or_default()
                .entry(format!("{thread} [{tid}]"))
                .or_default()
                .entry(self.said(source))
                .or_default() += 1;
        }
        let mut processes: Vec<_> = by_process.into_iter().collect();
        processes.sort_by_key(|(key, threads)| {
            (
                key.0,
                std::cmp::Reverse(threads.values().flat_map(BTreeMap::values).sum::<u64>()),
            )
        });
        for ((class, process), threads) in processes {
            let total: u64 = threads.values().flat_map(BTreeMap::values).sum();
            println!("{RESTED} {what}: {class:?} {process}: {total}");
            if class == Class::Session {
                // When the session's woke, the first sixteen: a waker the
                // rest's start left settling is told from one that recurs.
                let at: Vec<String> = self
                    .wakeups
                    .iter()
                    .zip(&self.woken_at)
                    .filter(|((tid, _), _)| self.whose(*tid).0 == process)
                    .take(16)
                    .map(|(_, at)| format!("{:.3}", at.as_secs_f64()))
                    .collect();
                println!("{RESTED} {what}:   at {} s", at.join(", "));
            }
            let mut threads: Vec<_> = threads.into_iter().collect();
            threads.sort_by_key(|(_, sources)| std::cmp::Reverse(sources.values().sum::<u64>()));
            for (thread, sources) in threads {
                let count: u64 = sources.values().sum();
                println!("{RESTED} {what}:   {thread}: {count}");
                let mut sources: Vec<_> = sources.into_iter().collect();
                sources.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
                for (source, count) in sources.iter().take(8) {
                    println!("{RESTED} {what}:     {count} by {source}");
                }
            }
        }
        for (name, count) in &self.interrupts {
            println!("{RESTED} {what}: interrupt {name}: {count}");
        }
        for (at, tid) in &self.frames {
            let (process, _, thread) = self.whose(*tid);
            println!(
                "{RESTED} {what}: frame at {:.3} s by {process} {thread}",
                at.as_secs_f64()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trace_that_lost_events_says_so() {
        for loss in [
            "CPU:1 [LOST 3 EVENTS]",
            "# entries-in-buffer/entries-written: 2/5   #P:2",
        ] {
            let said = format!(
                "PERSON 1000\nTRACE\n{loss}\n\
                 testd-99 [000] ..... 1.000000: tracing_mark_write: frametrace trigger rest\n\
                 testd-99 [000] ..... 2.000000: tracing_mark_write: frametrace stop\n"
            );
            assert!(rest_from(&said).lost, "{loss}");
        }
    }

    #[test]
    fn a_rest_s_wakeups_are_named_by_their_timer_or_their_waker_and_its_frames_counted() {
        let said = "\
BEFORE 59
AFTER 61
PERSON 1000
PROCESS 10 1000 0::/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-panel.service
TASK 10 10 (atomos-shell) S 1 10 10 0 -1 4194560 0 0
TASK 10 11 (gmain) S 1 10 10 0 -1 4194624 0 0
PROCESS 20 1000 0::/user.slice/user-1000.slice/session-1.scope
TASK 20 20 (atomos-composit) S 1 20 20 0 -1 4194560 0 0
PROCESS 2 0 0::/
TASK 2 2 (kthreadd) S 0 0 0 0 -1 2129984 0 0
TRACE
# tracer: nop
# entries-in-buffer/entries-written: 17/17   #P:2
            testd-99      [000] .....   100.000000: tracing_mark_write: frametrace trigger rest
           gmain-11      [001] .....   100.100000: hrtimer_start: hrtimer=00000000aa function=hrtimer_wakeup expires=101100000000 softexpires=101100000000 mode=ABS
          <idle>-0       [001] d.h1.   101.100000: hrtimer_expire_entry: hrtimer=00000000aa function=hrtimer_wakeup now=101100000000
          <idle>-0       [001] d.h2.   101.100001: sched_waking: comm=gmain pid=11 prio=120 target_cpu=001
          <idle>-0       [001] d.h1.   101.100002: hrtimer_expire_exit: hrtimer=00000000aa
    atomos-shell-10      [000] .....   101.200000: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
 atomos-composit-20      [000] .....   101.300000: atomic_commit: (drm_mode_atomic_ioctl+0x0/0x10) flags=0x200
 atomos-composit-20      [000] .....   101.300001: plane_framebuffer: (drm_atomic_set_fb_for_plane+0x0/0x10) plane=0xffff framebuffer=0xffff8881
 atomos-composit-20      [000] .....   101.300002: atomic_committed: (drm_mode_atomic_ioctl+0x0/0x10 <- x) result=0
 atomos-composit-20      [000] .....   101.400000: atomic_commit: (drm_mode_atomic_ioctl+0x0/0x10) flags=0x300
 atomos-composit-20      [000] .....   101.400002: atomic_committed: (drm_mode_atomic_ioctl+0x0/0x10 <- x) result=0
          <idle>-0       [000] d.h1.   101.500000: sched_waking: comm=kthreadd pid=2 prio=120 target_cpu=000
           gmain-11      [001] .....   101.600000: sched_process_fork: comm=gmain pid=11 child_comm=pool-0 child_pid=30
          <idle>-0       [001] d.s1.   101.700000: timer_expire_entry: timer=00000000bb function=process_timeout now=4294 baseclk=4294
          <idle>-0       [001] d.s2.   101.700001: sched_waking: comm=pool-0 pid=30 prio=120 target_cpu=001
          <idle>-0       [001] d.s1.   101.700002: timer_expire_exit: timer=00000000bb
    atomos-shell-10      [000] d.s2.   101.800000: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
            testd-99      [000] .....   102.000000: tracing_mark_write: frametrace stop
";
        let rest = rest_from(said);
        assert_eq!(rest.lasted, Duration::from_secs(2));
        assert_eq!(
            rest.wakeups,
            vec![
                (
                    11,
                    Waker::Timer {
                        function: "hrtimer_wakeup".to_owned(),
                        armed_by: Some(11),
                        after_ms: Some(1000),
                    }
                ),
                (20, Waker::Task(10)),
                (2, Waker::Interrupt),
                (
                    30,
                    Waker::Timer {
                        function: "process_timeout".to_owned(),
                        armed_by: None,
                        after_ms: None,
                    }
                ),
                // In a soft interrupt's context, no timer's: the
                // interrupt's, not the task it came upon.
                (20, Waker::Interrupt),
            ]
        );
        assert_eq!(rest.frames, vec![(Duration::from_micros(1_300_002), 20)]);
        assert_eq!(
            rest.woken_at
                .iter()
                .map(Duration::as_micros)
                .collect::<Vec<_>>(),
            [1_100_001, 1_200_000, 1_500_000, 1_700_001, 1_800_000]
        );
        assert_eq!(rest.an_hour(Class::Session), 7200);
        assert_eq!(rest.an_hour(Class::Kernel), 1800);
        assert_eq!(rest.whose(11).2, "gmain");
        // A task begun and ended in the rest: its forker's process.
        assert_eq!(
            rest.whose(30),
            (
                "atomos-shell (atomos-panel.service)".to_owned(),
                Class::Session,
                "pool-0 (forked)".to_owned()
            )
        );
        // One neither seen nor forked in the trace: the system's, gone.
        assert_eq!(rest.whose(77).0, "task 77 (gone)");
        assert_eq!(rest.whose(20).0, "atomos-composit (session-1.scope)");
        assert!(!rest.lost);
        assert_eq!(rest.turns(), 1);
        assert_eq!(
            rest.by_process(Class::Session),
            BTreeMap::from([
                ("atomos-composit (session-1.scope)".to_owned(), 2),
                ("atomos-shell (atomos-panel.service)".to_owned(), 2),
            ])
        );
    }

    #[test]
    fn a_kernel_worker_s_wakeup_is_named_by_the_work_it_ran() {
        let said = "\
BEFORE 59
AFTER 61
PERSON 1000
PROCESS 20 1000 0::/user.slice/user-1000.slice/session-1.scope
TASK 20 20 (atomos-composit) S 1 20 20 0 -1 4194560 0 0
PROCESS 14 0 0::/
TASK 14 14 (kworker/u8:1-events_unbound) I 2 0 0 0 -1 69238880 0 0
TRACE
            testd-99      [000] .....   100.000000: tracing_mark_write: frametrace trigger rest
 kworker/u8:1-14      [001] .....   100.500000: workqueue_execute_start: work struct 00000000cc: function commit_work
 kworker/u8:1-14      [001] .....   100.500001: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
 kworker/u8:1-14      [001] .....   100.600000: workqueue_execute_start: work struct 00000000dd: function vmstat_update
            testd-99      [000] .....   102.000000: tracing_mark_write: frametrace stop
";
        let rest = rest_from(said);
        // The worker's wakeup is its work's, the one it ran then, not the
        // one it ran after.
        let work = Waker::Work {
            function: "commit_work".to_owned(),
            by: 14,
        };
        assert_eq!(rest.wakeups, vec![(20, work.clone())]);
        assert_eq!(
            rest.said(&work),
            "work commit_work of kworker/u8:1-events_unbound () kworker/u8:1-events_unbound"
        );
    }

    /// A rest of one turn of the minute at an untouched desktop: the bar's
    /// commit wakes the compositor, which shows a frame, and the kernel's
    /// commit work completes its flip -- with `planted`, trace lines laid in
    /// before the rest's stop.
    fn one_turn_with(planted: &str) -> Rest {
        rest_from(&format!(
            "\
BEFORE 59
AFTER 61
PERSON 1000
PROCESS 10 1000 0::/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-shell-panel.service
TASK 10 10 (atomos-shell) S 1 10 10 0 -1 4194560 0 0
PROCESS 20 1000 0::/user.slice/user-1000.slice/session-1.scope
TASK 20 20 (atomos-composit) S 1 20 20 0 -1 4194560 0 0
PROCESS 14 0 0::/
TASK 14 14 (kworker/u8:1-events_unbound) I 2 0 0 0 -1 69238880 0 0
TRACE
            testd-99      [000] .....   100.000000: tracing_mark_write: frametrace trigger rest
    atomos-shell-10      [000] .....   100.200000: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
 atomos-composit-20      [000] .....   100.300000: atomic_commit: (drm_mode_atomic_ioctl+0x0/0x10) flags=0x200
 atomos-composit-20      [000] .....   100.300001: plane_framebuffer: (drm_atomic_set_fb_for_plane+0x0/0x10) plane=0xffff framebuffer=0xffff8881
 atomos-composit-20      [000] .....   100.300002: atomic_committed: (drm_mode_atomic_ioctl+0x0/0x10 <- x) result=0
 kworker/u8:1-14      [001] .....   100.316000: workqueue_execute_start: work struct 00000000cc: function commit_work [drm_kms_helper]
 kworker/u8:1-14      [001] .....   100.316001: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
{planted}            testd-99      [000] .....   102.000000: tracing_mark_write: frametrace stop
"
        ))
    }

    /// The bar of [`one_turn_with`], as the rest names it.
    const PANEL: &str = "(atomos-shell-panel.service)";

    #[test]
    fn the_compositor_woken_by_the_bar_s_commit_and_its_flip_is_within_its_causes() {
        let rest = one_turn_with("");
        assert_eq!(rest.turns(), 1);
        assert_eq!(rest.frames.len(), 1);
        assert_eq!(
            rest.compositor_beyond_its_causes(PANEL, 1, 0, None),
            Vec::<String>::new()
        );
    }

    /// The breakers: a second commit of the bar in the turn, a timer of the
    /// compositor's own of 30 s, and a kernel work it asked for no event of,
    /// each red by its name.
    #[test]
    fn the_compositor_woken_beyond_its_causes_is_said_by_each_cause() {
        let second_commit = "    atomos-shell-10      [000] .....   101.200000: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000\n";
        assert_eq!(
            one_turn_with(second_commit).compositor_beyond_its_causes(PANEL, 1, 0, None),
            vec![
                "the compositor woken 2 times by the bar's commits in a rest its clock turned 1 \
                 minutes in, one a turn allowed"
                    .to_owned()
            ]
        );
        let own_timer = "\
 atomos-composit-20      [000] .....   100.400000: hrtimer_start: hrtimer=00000000ee function=hrtimer_wakeup expires=130400000000 softexpires=130400000000 mode=ABS
          <idle>-0       [000] d.h1.   101.400000: hrtimer_expire_entry: hrtimer=00000000ee function=hrtimer_wakeup now=130400000000
          <idle>-0       [000] d.h2.   101.400001: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
          <idle>-0       [000] d.h1.   101.400002: hrtimer_expire_exit: hrtimer=00000000ee
";
        assert_eq!(
            one_turn_with(own_timer).compositor_beyond_its_causes(PANEL, 1, 0, None),
            vec![
                "the compositor woken by timer hrtimer_wakeup armed by atomos-composit \
                 (session-1.scope) atomos-composit for 30000 ms: nothing it asked for at an \
                 untouched desktop"
                    .to_owned()
            ]
        );
        let other_work = "\
 kworker/u8:1-14      [001] .....   101.500000: workqueue_execute_start: work struct 00000000ff: function vmstat_update
 kworker/u8:1-14      [001] .....   101.500001: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
";
        assert_eq!(
            one_turn_with(other_work).compositor_beyond_its_causes(PANEL, 1, 0, None),
            vec![
                "the compositor woken by work vmstat_update of kworker/u8:1-events_unbound () \
                 kworker/u8:1-events_unbound: nothing it asked for at an untouched desktop"
                    .to_owned()
            ]
        );
    }

    /// `count` looks of the compositor's frame record after the turn's
    /// flip, each a timer of its own armed for a quarter second, as trace
    /// lines for [`one_turn_with`].
    fn record_looks(count: u32) -> String {
        use std::fmt::Write as _;

        let mut lines = String::new();
        for look in 0..count {
            let armed = 100.5 + f64::from(look) * 0.3;
            let expires = armed + 0.25;
            let nanos = |seconds: f64| format!("{:.0}", seconds * 1e9);
            write!(
                lines,
                " atomos-composit-20      [000] .....   {armed:.6}: hrtimer_start: hrtimer=00000000a{look} function=timerfd_tmrproc expires={} softexpires={} mode=ABS
          <idle>-0       [000] d.h1.   {expires:.6}: hrtimer_expire_entry: hrtimer=00000000a{look} function=timerfd_tmrproc now={}
          <idle>-0       [000] d.h2.   {:.6}: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
          <idle>-0       [000] d.h1.   {:.6}: hrtimer_expire_exit: hrtimer=00000000a{look}
",
                nanos(expires),
                nanos(expires),
                nanos(expires),
                expires + 0.000_001,
                expires + 0.000_002,
            )
            .expect("written to a string");
        }
        lines
    }

    /// Verifies the judgment of a drop: the frame record's looks at a drop
    /// it said, timers of the compositor's own, are the drop's, three a drop
    /// at most; the same looks where it said none, and a fourth look at one,
    /// are red -- a record that looked for ever is never taken for one that
    /// looked at a drop. Technique: boundary value. Oracle: the frame
    /// record's three looks at a still picture.
    #[test]
    fn the_compositor_s_own_timers_are_its_frame_record_s_looks_at_a_drop_it_said_three_at_most() {
        let three = one_turn_with(&record_looks(3));
        assert_eq!(
            three.compositor_beyond_its_causes(PANEL, 1, 1, None),
            Vec::<String>::new()
        );
        let unsaid = three.compositor_beyond_its_causes(PANEL, 1, 0, None);
        assert_eq!(unsaid.len(), 3, "{unsaid:?}");
        assert!(
            unsaid[0].starts_with(
                "the compositor woken by timer timerfd_tmrproc armed by atomos-composit"
            ),
            "{unsaid:?}"
        );
        let four = one_turn_with(&record_looks(4)).compositor_beyond_its_causes(PANEL, 1, 1, None);
        assert_eq!(four.len(), 1, "{four:?}");
        assert!(
            four[0].starts_with(
                "the compositor woken 4 times by timers of its own in a rest in which its frame \
                 record said 1 drops, 3 looks a drop allowed: timer timerfd_tmrproc armed by \
                 atomos-composit (session-1.scope) atomos-composit for 250 ms"
            ),
            "{four:?}"
        );
    }

    /// Timers of the compositor's loop (`timerfd_tmrproc`) as trace lines for
    /// [`one_turn_with`]: each `(armed, expires)` in seconds of the trace's
    /// clock, armed by the compositor, or before the rest where `armed` is
    /// none.
    fn loop_timers(timers: &[(Option<f64>, f64)]) -> String {
        use std::fmt::Write as _;

        let nanos = |seconds: f64| format!("{:.0}", seconds * 1e9);
        let mut lines = String::new();
        for (number, (armed, expires)) in timers.iter().enumerate() {
            if let Some(armed) = armed {
                writeln!(
                    lines,
                    " atomos-composit-20      [000] .....   {armed:.6}: hrtimer_start: hrtimer=00000000c{number} function=timerfd_tmrproc expires={} softexpires={} mode=ABS",
                    nanos(*expires),
                    nanos(*expires),
                )
                .expect("written to a string");
            }
            write!(
                lines,
                "          <idle>-0       [000] d.h1.   {expires:.6}: hrtimer_expire_entry: hrtimer=00000000c{number} function=timerfd_tmrproc now={}
          <idle>-0       [000] d.h2.   {:.6}: sched_waking: comm=atomos-composit pid=20 prio=120 target_cpu=000
          <idle>-0       [000] d.h1.   {:.6}: hrtimer_expire_exit: hrtimer=00000000c{number}
",
                nanos(*expires),
                expires + 0.000_001,
                expires + 0.000_002,
            )
            .expect("written to a string");
        }
        lines
    }

    /// The watchdog's signs of life at a rest of half a second's half
    /// period: one armed before the rest, then each half a second after the
    /// last -- the one after the bar's turn armed for what was left of the
    /// half, 400 ms.
    const TICKS: [(Option<f64>, f64); 4] = [
        (None, 100.1),
        (Some(100.2), 100.6),
        (Some(100.6), 101.1),
        (Some(101.1), 101.6),
    ];

    /// Verifies the judgment of the watchdog's wake: the compositor's loop
    /// timers half its watchdog's time apart -- the one a turn cut short
    /// among them -- are its signs of life and nothing beyond its causes;
    /// with no watchdog the same timers are red. The breaker: a second
    /// periodic timer of the compositor's own, every 300 ms, is red by its
    /// timers. Technique: partition, with the breaker. Oracle: the loop's
    /// tells every half of `WATCHDOG_USEC` (`sd_watchdog_enabled(3)`).
    #[test]
    fn the_compositor_s_watchdog_wakes_it_once_a_half_period_and_no_other_timer_with_it() {
        let half = Duration::from_millis(500);
        let ticked = one_turn_with(&loop_timers(&TICKS));
        assert_eq!(ticked.watchdog_ticks(half).len(), 4);
        assert_eq!(
            ticked.compositor_beyond_its_causes(PANEL, 1, 0, Some(half)),
            Vec::<String>::new()
        );
        let unwatched = ticked.compositor_beyond_its_causes(PANEL, 1, 0, None);
        assert_eq!(unwatched.len(), 4, "{unwatched:?}");
        let second: Vec<(Option<f64>, f64)> = TICKS
            .into_iter()
            .chain((0..5).map(|step| {
                let expires = 100.45 + f64::from(step) * 0.3;
                (Some(expires - 0.3), expires)
            }))
            .collect();
        let broken = one_turn_with(&loop_timers(&second)).compositor_beyond_its_causes(
            PANEL,
            1,
            0,
            Some(half),
        );
        assert!(
            broken.iter().any(|said| said.starts_with(
                "the compositor woken by timer timerfd_tmrproc armed by atomos-composit \
                 (session-1.scope) atomos-composit for 300 ms: nothing it asked for"
            )),
            "{broken:?}"
        );
    }

    #[test]
    fn the_turns_of_the_minute_are_counted_and_those_at_the_rest_s_edges_told() {
        let mut rest = Rest::default();
        rest.tasks.clock = (59, 61);
        assert_eq!(rest.turns(), 1);
        assert_eq!(rest.turns_at_its_edges(), 0);
        // A turn in the second before the rest counts, and is said to be
        // at its edge; one before not.
        rest.tasks.clock = (60, 119);
        assert_eq!(rest.turns(), 1);
        assert_eq!(rest.turns_at_its_edges(), 1);
        rest.tasks.clock = (61, 119);
        assert_eq!(rest.turns(), 0);
        assert_eq!(rest.turns_at_its_edges(), 0);
        // A turn in the second before the stop's mark, at its other edge;
        // and one at each.
        rest.tasks.clock = (61, 120);
        assert_eq!(rest.turns(), 1);
        assert_eq!(rest.turns_at_its_edges(), 1);
        rest.tasks.clock = (60, 180);
        assert_eq!(rest.turns(), 3);
        assert_eq!(rest.turns_at_its_edges(), 2);
    }
}
