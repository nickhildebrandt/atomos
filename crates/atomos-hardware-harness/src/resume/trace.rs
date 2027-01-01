// SPDX-License-Identifier: Apache-2.0

//! The kernel's trace of a sleep and its resume, as the harness's recorder
//! ([`super::recorder`]) has tracefs write it out: the power-management
//! tracepoints' events, DRM's delivered blanks and the recorder's marks of
//! the wall clock, each with its time on the instance's clock (`boot`, the
//! one that counts the time asleep) -- and, where the recorder records a
//! lid's closing ([`super::recorder::Span::Closing`]), systemd-sleep's
//! start, each control group's freeze and its frozen state, and each
//! uninterruptible switch with the kernel stack its trigger recorded.
//!
//! Each line is read by the one reader of tracefs's lines
//! (`atomos_frametrace::line`), each event's own text here, as Linux 6.12
//! writes it (`include/trace/events/power.h`, `drm_trace.h`, `cgroup.h`,
//! `sched.h`; a stack by `trace_stack_print`):
//!
//! ```text
//!    systemd-sleep-4130    [003] .....   386.238016: suspend_resume: dpm_resume_noirq[16] end
//!   kworker/u48:47-1400    [006] .....   385.933612: device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus [resume]
//!   kworker/u48:47-1400    [006] .....   385.944816: device_pm_callback_end: e1000e 0000:00:1f.6, err=0
//!           <idle>-0       [011] d.h2.   386.526864: drm_vblank_event: crtc=0, seq=8317, time=149970373240, high-prec=true
//!             bash-4040    [010] .....   317.366566: tracing_mark_write: hardware-harness wall-clock 1798022814439374482
//!    systemd-sleep-4130    [005] .....   325.947101: sched_process_exec: filename=/usr/lib/systemd/systemd-sleep pid=4130 old_pid=4130
//!          systemd-1       [002] .....   325.960310: cgroup_freeze: root=0 id=4211 level=3 path=/user.slice/user-40907.slice/session-c1.scope
//!    atomos-files-2290     [009] d..2.   325.960412: sched_switch: prev_comm=atomos-files prev_pid=2290 prev_prio=120 prev_state=D ==> next_comm=swapper/9 next_pid=0 next_prio=120
//!    atomos-files-2290     [009] d..2.   325.960415: <stack trace>
//!  => io_schedule
//!    atomos-files-2290     [009] d..1.   325.961020: cgroup_notify_frozen: root=0 id=4211 level=3 path=/user.slice/user-40907.slice/session-c1.scope val=1
//! ```
//!
//! [`read`] reads exactly that and refuses everything else with its line:
//! an event the recorder does not enable is not in a trace it made, and a
//! switch is read only as the uninterruptible one the recorder filters
//! for. A stack belongs to the switch recorded just before it on its CPU:
//! the trigger records it in the same switch, after the event
//! (`event_triggers_post_call`), with the scheduler's lock held. The
//! header's account and the kernel's words of a loss are kept
//! ([`Trace::lost`]): a trace that lost an event cannot say a resume's or
//! a closing's phases whole.

use std::collections::{BTreeMap, BTreeSet};

use atomos_frametrace::line::{self, Line, STACK, Stamped, decimal, digits};

use super::recorder::MARK;

/// A trace, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// The events the kernel wrote into the buffer while tracing.
    pub written: u64,
    /// The events the buffer still held when it was read.
    pub kept: u64,
    /// The lines in which the kernel said it lost events.
    pub losses: u64,
    /// The events, in the order of their times.
    pub events: Vec<Event>,
}

impl Trace {
    /// The events the trace is known to have lost: those overwritten
    /// before it was read, and one at least for each line in which the
    /// kernel said it lost some.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.written
            .saturating_sub(self.kept)
            .saturating_add(self.losses)
    }
}

/// One event of the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// When, on the boot clock, in nanoseconds; the trace says it to the
    /// microsecond.
    pub time_ns: i64,
    /// What happened.
    pub kind: Kind,
}

/// What an event says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `suspend_resume`: a step of the sleep or of the resume began or
    /// ended -- `machine_suspend`, `dpm_resume_noirq`, `thaw_processes`.
    Step {
        /// The step, by the kernel's name for it.
        step: String,
        /// The number the kernel writes in brackets beside it: for
        /// `machine_suspend` the state slept in (1 to idle, 3 to memory),
        /// for the devices' steps the event of power management.
        value: u64,
        /// Whether it began; it ended otherwise.
        begun: bool,
    },
    /// `device_pm_callback_start`: a device's callback began.
    CallbackBegun {
        /// The device, as its driver and its name: `e1000e 0000:00:1f.6`.
        device: String,
        /// What the callback is for: `resume`, `suspend`.
        event: String,
    },
    /// `device_pm_callback_end`: a device's callback ended.
    CallbackEnded {
        /// The device, as its driver and its name.
        device: String,
        /// What it returned: zero, or a negated error number.
        error: i32,
    },
    /// `drm_vblank_event`: a blank delivered to a client of the display --
    /// a page flip completed, or a wait for a blank ended.
    Blank,
    /// The recorder's mark: the wall clock as it was read just before the
    /// mark was written, in nanoseconds since the epoch.
    Wall(i64),
    /// `sched_process_exec`: a program began in a process, by `execve`.
    Exec {
        /// The program, as `execve` was given it:
        /// `/usr/lib/systemd/systemd-sleep`.
        program: String,
    },
    /// `cgroup_freeze`: a control group set to freeze -- its own
    /// `cgroup.freeze` written, or an ancestor's -- and each of its tasks
    /// told to stop on its way back to user space.
    Freeze {
        /// The control group, from the hierarchy's root:
        /// `/user.slice/user-40907.slice/session-c1.scope`.
        path: String,
        /// The thread id of the task that wrote the freeze: PID 1 for a
        /// unit's, a user's manager for a group it was delegated.
        pid: u32,
    },
    /// `cgroup_notify_frozen`: a control group's frozen state, said where it
    /// changed or where a write changed nothing.
    Frozen {
        /// The control group, from the hierarchy's root.
        path: String,
        /// Whether it is frozen now.
        frozen: bool,
        /// The thread id of the task in which the kernel said it: for a
        /// control group that froze, the task that froze last in it -- or
        /// the writer, where none was left to wait for. The task's own
        /// name is not kept: a script or a thread chooses it.
        pid: u32,
    },
    /// `sched_switch`, as the recorder filters it: a task gone to sleep
    /// uninterruptibly (`prev_state=D`, which a killable wait is too),
    /// where no signal and no freeze wakes it.
    Uninterruptible {
        /// The task's thread id; its own name is not kept.
        pid: u32,
        /// The kernel stack its trigger recorded, innermost first, as the
        /// kernel names each frame.
        stack: Vec<String>,
    },
}

atomos_error::error! {
    /// Why a trace does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line is not one of the trace's.
        #[error("line {line} of the trace: {fault}")]
        Malformed {
            /// The line, counting from one.
            line: usize,
            /// What is wrong with it.
            fault: Fault,
        },
        /// The header does not say how many events were written and kept, so
        /// that a loss could not be seen.
        #[error(
            "the trace says nowhere how many events were written and kept \
             (\"# entries-in-buffer/entries-written:\"), so a loss could not be seen"
        )]
        Unaccounted,
        /// The events are not in the order of their times.
        #[error("line {line} of the trace is earlier than the line before it")]
        Disordered {
            /// The line, counting from one.
            line: usize,
        },
    }
}

atomos_error::error! {
    /// What is wrong with a line ([`Error::Malformed`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Fault {
        /// It is no line of tracefs's.
        #[error("{0}")]
        Line(line::Error),
        /// Its event is not one the recorder enables.
        #[error("the event {0} is none the recorder enables")]
        Event(String),
        /// Its event's text is not what the kernel writes for it.
        #[error("the {event} event's text is not \"{expected}\"")]
        Fields {
            /// The event's name.
            event: &'static str,
            /// What the kernel writes for it.
            expected: &'static str,
        },
        /// A kernel stack begins where no uninterruptible switch was the last
        /// event of its CPU -- but as its CPU's first record in a trace that
        /// lost events, whose switch the buffer overwrote: that stack is passed
        /// over, and the loss said by the trace's account.
        #[error("a kernel stack follows no uninterruptible switch of its CPU")]
        Unpaired,
        /// A frame of a kernel stack stands where no stack begins above it.
        #[error("a frame of a kernel stack stands where none begins above it")]
        Frame,
    }
}

/// Read a trace.
///
/// # Errors
///
/// [`Error::Malformed`] for a line that is no event the recorder enables in
/// the kernel's format, [`Error::Unaccounted`] for a trace without the
/// header that accounts for its events, [`Error::Disordered`] for an event
/// earlier than the one before it.
pub fn read(text: &str) -> Result<Trace, Error> {
    let mut account = None;
    let mut losses = 0_u64;
    let mut events: Vec<Event> = Vec::new();
    // Each CPU's switch whose stack has not begun, where it is the CPU's
    // last event, by its index and its task; the stack whose frames follow;
    // and the CPUs that have had a record.
    let mut unpaired: BTreeMap<u32, (usize, u32)> = BTreeMap::new();
    let mut stacking: Option<Stacking> = None;
    let mut begun: BTreeSet<u32> = BTreeSet::new();
    for (index, text) in text.lines().enumerate() {
        let number = index + 1;
        let malformed = |fault| Error::Malformed {
            line: number,
            fault,
        };
        let read = line::read(text).map_err(|error| malformed(Fault::Line(error)))?;
        // A stack's frames follow its beginning without a line between: the
        // first line that is no frame ends it.
        let mut framing = stacking.take();
        if !matches!(read, Line::Frame(_))
            && let Some(Stacking::Of(switch, pid, stack)) = framing.take()
        {
            stacked_on(&mut events, (switch, pid, stack));
        }
        let stamped = match read {
            Line::Frame(frame) => {
                stacking = Some(match framing.ok_or_else(|| malformed(Fault::Frame))? {
                    Stacking::Of(switch, pid, mut stack) => {
                        stack.push(frame.to_owned());
                        Stacking::Of(switch, pid, stack)
                    }
                    Stacking::Overwritten => Stacking::Overwritten,
                });
                continue;
            }
            Line::Blank | Line::Header => continue,
            Line::Account { kept, written } => {
                account = Some((kept, written));
                continue;
            }
            Line::Loss => {
                losses += 1;
                continue;
            }
            Line::Event(stamped) => stamped,
        };
        let first_of_its_cpu = begun.insert(stamped.cpu);
        if stamped.name == STACK {
            let lossy = losses > 0 || account.is_some_and(|(kept, written)| written > kept);
            stacking = Some(match unpaired.remove(&stamped.cpu) {
                Some((switch, pid)) => Stacking::Of(switch, pid, Vec::new()),
                None if first_of_its_cpu && lossy => Stacking::Overwritten,
                None => return Err(malformed(Fault::Unpaired)),
            });
            continue;
        }
        let kind = kind(&stamped).map_err(malformed)?;
        if events
            .last()
            .is_some_and(|last| last.time_ns > stamped.time_ns)
        {
            return Err(Error::Disordered { line: number });
        }
        if let Kind::Uninterruptible { pid, .. } = kind {
            unpaired.insert(stamped.cpu, (events.len(), pid));
        } else {
            unpaired.remove(&stamped.cpu);
        }
        events.push(Event {
            time_ns: stamped.time_ns,
            kind,
        });
    }
    if let Some(Stacking::Of(switch, pid, stack)) = stacking {
        stacked_on(&mut events, (switch, pid, stack));
    }
    let (kept, written) = account.ok_or(Error::Unaccounted)?;
    Ok(Trace {
        written,
        kept,
        losses,
        events,
    })
}

/// A kernel stack being read.
enum Stacking {
    /// Its switch's index and task, and its frames so far.
    Of(usize, u32, Vec<String>),
    /// Its switch the buffer overwrote before the trace was read: its
    /// frames are passed over.
    Overwritten,
}

/// The stack `stacked` read -- its switch's index, the switch's task and
/// its frames -- given to its switch in `events`.
fn stacked_on(events: &mut [Event], (switch, pid, stack): (usize, u32, Vec<String>)) {
    events[switch].kind = Kind::Uninterruptible { pid, stack };
}

/// The event's own text, read for its name.
fn kind(stamped: &Stamped<'_>) -> Result<Kind, Fault> {
    let text = stamped.text;
    match stamped.name {
        "suspend_resume" => step(text).ok_or(Fault::Fields {
            event: "suspend_resume",
            expected: "<step>[<n>] begin|end",
        }),
        "device_pm_callback_start" => callback_begun(text).ok_or(Fault::Fields {
            event: "device_pm_callback_start",
            expected: "<driver> <device>, parent: <parent>, <callback>[<event>]",
        }),
        "device_pm_callback_end" => text
            .rsplit_once(", err=")
            .and_then(|(device, error)| {
                Some(Kind::CallbackEnded {
                    device: named(device)?.to_owned(),
                    error: decimal(error)?,
                })
            })
            .ok_or(Fault::Fields {
                event: "device_pm_callback_end",
                expected: "<driver> <device>, err=<decimal>",
            }),
        "drm_vblank_event" => {
            text.starts_with("crtc=")
                .then_some(Kind::Blank)
                .ok_or(Fault::Fields {
                    event: "drm_vblank_event",
                    expected: "crtc=<n>, seq=<n>, time=<ns>, high-prec=true|false",
                })
        }
        "tracing_mark_write" => text
            .strip_prefix(MARK)
            .and_then(digits)
            .and_then(|wall| i64::try_from(wall).ok())
            .map(Kind::Wall)
            .ok_or(Fault::Fields {
                event: "tracing_mark_write",
                expected: "hardware-harness wall-clock <ns since the epoch>",
            }),
        "sched_process_exec" => exec(text).ok_or(Fault::Fields {
            event: "sched_process_exec",
            expected: "filename=<program> pid=<n> old_pid=<n>",
        }),
        "cgroup_freeze" => group(text)
            .map(|path| Kind::Freeze {
                path: path.to_owned(),
                pid: stamped.pid,
            })
            .ok_or(Fault::Fields {
                event: "cgroup_freeze",
                expected: "root=<n> id=<n> level=<n> path=/<path>",
            }),
        "cgroup_notify_frozen" => text
            .rsplit_once(" val=")
            .and_then(|(group_text, value)| {
                let frozen = match value {
                    "1" => true,
                    "0" => false,
                    _ => return None,
                };
                Some(Kind::Frozen {
                    path: group(group_text)?.to_owned(),
                    frozen,
                    pid: stamped.pid,
                })
            })
            .ok_or(Fault::Fields {
                event: "cgroup_notify_frozen",
                expected: "root=<n> id=<n> level=<n> path=/<path> val=0|1",
            }),
        "sched_switch" => uninterruptible(text).ok_or(Fault::Fields {
            event: "sched_switch",
            expected: "prev_comm=<task> prev_pid=<n> prev_prio=<n> prev_state=D ==> \
                       next_comm=<task> next_pid=<n> next_prio=<n>",
        }),
        other => Err(Fault::Event(other.to_owned())),
    }
}

/// `sched_process_exec`'s text: `filename=<program> pid=<n> old_pid=<n>`.
fn exec(text: &str) -> Option<Kind> {
    let (rest, old) = text.rsplit_once(" old_pid=")?;
    let (program, pid) = rest.strip_prefix("filename=")?.rsplit_once(" pid=")?;
    digits(old)?;
    if program.is_empty() {
        return None;
    }
    u32::try_from(digits(pid)?).ok()?;
    Some(Kind::Exec {
        program: program.to_owned(),
    })
}

/// A control group's path in the text of the cgroup events' class:
/// `root=<n> id=<n> level=<n> path=/<path>`.
fn group(text: &str) -> Option<&str> {
    let (root, rest) = text.strip_prefix("root=")?.split_once(" id=")?;
    let (id, rest) = rest.split_once(" level=")?;
    let (level, path) = rest.split_once(" path=")?;
    decimal::<i32>(root)?;
    digits(id)?;
    decimal::<i32>(level)?;
    path.starts_with('/').then_some(path)
}

/// `sched_switch`'s text of an uninterruptible switch:
/// `prev_comm=<task> prev_pid=<n> prev_prio=<n> prev_state=D ==>
/// next_comm=<task> next_pid=<n> next_prio=<n>`. A task's name may hold
/// anything, so the switch's arrow is the first ` ==> ` on both sides of
/// which the tasks' fields read.
fn uninterruptible(text: &str) -> Option<Kind> {
    let previous = text.strip_prefix("prev_comm=")?;
    previous.match_indices(" ==> ").find_map(|(at, _)| {
        let next = previous[at + 5..].strip_prefix("next_comm=")?;
        let (next, prio) = next.rsplit_once(" next_prio=")?;
        decimal::<i32>(prio)?;
        digits(next.rsplit_once(" next_pid=")?.1)?;
        let (rest, state) = previous[..at].rsplit_once(" prev_state=")?;
        let (rest, prio) = rest.rsplit_once(" prev_prio=")?;
        let pid = rest.rsplit_once(" prev_pid=")?.1;
        decimal::<i32>(prio)?;
        if state != "D" {
            return None;
        }
        Some(Kind::Uninterruptible {
            pid: u32::try_from(digits(pid)?).ok()?,
            stack: Vec::new(),
        })
    })
}

/// `suspend_resume`'s text: `<step>[<n>] begin` or `end`.
fn step(text: &str) -> Option<Kind> {
    let (step, edge) = text.rsplit_once(' ')?;
    let begun = match edge {
        "begin" => true,
        "end" => false,
        _ => return None,
    };
    let (step, value) = step.strip_suffix(']')?.rsplit_once('[')?;
    let value = digits(value)?;
    (!step.is_empty() && !step.contains(char::is_whitespace)).then(|| Kind::Step {
        step: step.to_owned(),
        value,
        begun,
    })
}

/// `device_pm_callback_start`'s text: `<driver> <device>, parent:
/// <parent>, <callback>[<event>]`, where the callback names the phase and
/// whose callback it is (`noirq bus `, `early power domain `) or nothing.
fn callback_begun(text: &str) -> Option<Kind> {
    let (device, rest) = text.split_once(", parent: ")?;
    let (_parent, called) = rest.split_once(", ")?;
    let (_callback, event) = called.strip_suffix(']')?.rsplit_once('[')?;
    let device = named(device)?;
    (!event.is_empty()).then(|| Kind::CallbackBegun {
        device: device.to_owned(),
        event: event.to_owned(),
    })
}

/// A device as the callbacks' events name it, its driver and its name, or
/// none where that is empty.
fn named(device: &str) -> Option<&str> {
    (!device.trim().is_empty()).then_some(device)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::proptest;

    use super::{Error, Event, Fault, Kind, read};

    /// The header tracefs writes for `nop`, with an account.
    const HEADER: &str = "# tracer: nop\n#\n# entries-in-buffer/entries-written: 6/6   #P:12\n#\n";

    #[test]
    fn every_event_the_recorder_enables_is_read_as_the_kernel_writes_it() {
        let trace = read(&format!(
            "{HEADER}\
             \x20           bash-4040    [010] .....   317.366566: tracing_mark_write: hardware-harness wall-clock 1798022814439374482\n\
             \x20  systemd-sleep-4130    [007] .....   326.005347: suspend_resume: suspend_enter[1] begin\n\
             \x20 kworker/u48:47-1400    [006] .....   385.933612: device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus [resume]\n\
             \x20 kworker/u48:47-1400    [006] .....   385.944816: device_pm_callback_end: e1000e 0000:00:1f.6, err=-16\n\
             \x20  systemd-sleep-4130    [000] .....   386.653006: device_pm_callback_start: net home, parent: 0000:00:1f.6, [resume]\n\
             \x20         <idle>-0       [011] d.h2.   386.943120: drm_vblank_event: crtc=0, seq=8342, time=150386769804, high-prec=true\n"
        ))
        .expect("reads");
        assert_eq!(trace.lost(), 0);
        assert_eq!(
            trace.events,
            [
                Event {
                    time_ns: 317_366_566_000,
                    kind: Kind::Wall(1_798_022_814_439_374_482)
                },
                Event {
                    time_ns: 326_005_347_000,
                    kind: Kind::Step {
                        step: "suspend_enter".to_owned(),
                        value: 1,
                        begun: true
                    }
                },
                Event {
                    time_ns: 385_933_612_000,
                    kind: Kind::CallbackBegun {
                        device: "e1000e 0000:00:1f.6".to_owned(),
                        event: "resume".to_owned()
                    }
                },
                Event {
                    time_ns: 385_944_816_000,
                    kind: Kind::CallbackEnded {
                        device: "e1000e 0000:00:1f.6".to_owned(),
                        error: -16
                    }
                },
                Event {
                    time_ns: 386_653_006_000,
                    kind: Kind::CallbackBegun {
                        device: "net home".to_owned(),
                        event: "resume".to_owned()
                    }
                },
                Event {
                    time_ns: 386_943_120_000,
                    kind: Kind::Blank
                },
            ]
        );
    }

    #[test]
    fn a_closing_s_events_are_read_and_each_stack_goes_with_its_cpu_s_switch() {
        let trace = read(&format!(
            "{HEADER}\
             \x20  systemd-sleep-4130    [005] .....   325.947101: sched_process_exec: filename=/usr/lib/systemd/systemd-sleep pid=4130 old_pid=4130\n\
             \x20        systemd-1       [002] .....   325.960310: cgroup_freeze: root=0 id=4211 level=3 path=/user.slice/user-40907.slice/session-c1.scope\n\
             \x20 Web Content ==> x-2290 [009] d..2.   325.960412: sched_switch: prev_comm=Web Content ==> x prev_pid=2290 prev_prio=120 prev_state=D ==> next_comm=a ==> b next_pid=0 next_prio=-2\n\
             \x20     kworker/3:1-212     [003] d..2.   325.960413: sched_switch: prev_comm=kworker/3:1 prev_pid=212 prev_prio=120 prev_state=D ==> next_comm=swapper/3 next_pid=0 next_prio=120\n\
             \x20 Web Content ==> x-2290 [009] d..2.   325.960415: <stack trace>\n\
             \x20=> io_schedule\n\
             \x20=> 0xffffffffc0a1b2c3\n\
             \x20     kworker/3:1-212     [003] d..2.   325.960416: <stack trace>\n\
             \x20   atomos-files-2290     [009] d..1.   325.961020: cgroup_notify_frozen: root=0 id=4211 level=3 path=/user.slice/user-40907.slice/session-c1.scope val=1\n\
             \x20        systemd-1       [002] .....   325.961100: cgroup_notify_frozen: root=0 id=4 level=1 path=/user.slice val=0\n"
        ))
        .expect("reads");
        // A trace may end with a stack's frames: they are the stack's all
        // the same.
        let ended = read(&format!(
            "{HEADER}\
             \x20    kworker/3:1-212     [003] d..2.   325.960413: sched_switch: prev_comm=kworker/3:1 prev_pid=212 prev_prio=120 prev_state=D ==> next_comm=swapper/3 next_pid=0 next_prio=120\n\
             \x20    kworker/3:1-212     [003] d..2.   325.960416: <stack trace>\n\
             \x20=> msleep\n"
        ))
        .expect("reads");
        assert_eq!(
            ended.events[0].kind,
            Kind::Uninterruptible {
                pid: 212,
                stack: vec!["msleep".to_owned()]
            }
        );
        let kinds: Vec<Kind> = trace.events.into_iter().map(|event| event.kind).collect();
        assert_eq!(
            kinds,
            [
                Kind::Exec {
                    program: "/usr/lib/systemd/systemd-sleep".to_owned(),
                },
                Kind::Freeze {
                    path: "/user.slice/user-40907.slice/session-c1.scope".to_owned(),
                    pid: 1
                },
                Kind::Uninterruptible {
                    pid: 2290,
                    stack: vec!["io_schedule".to_owned(), "0xffffffffc0a1b2c3".to_owned()]
                },
                // A stack of no frames: the kernel writes its beginning
                // alone.
                Kind::Uninterruptible {
                    pid: 212,
                    stack: Vec::new()
                },
                Kind::Frozen {
                    path: "/user.slice/user-40907.slice/session-c1.scope".to_owned(),
                    frozen: true,
                    pid: 2290
                },
                Kind::Frozen {
                    path: "/user.slice".to_owned(),
                    frozen: false,
                    pid: 1
                },
            ]
        );
    }

    #[test]
    fn a_stack_whose_switch_the_buffer_overwrote_is_passed_over_and_the_loss_is_said() {
        let stack = "  a-7 [002] d..2. 1.000001: <stack trace>\n => schedule\n => msleep\n";
        let blank = "  a-7 [002] d..2. 1.000002: drm_vblank_event: crtc=0, seq=1, time=1, high-prec=false\n";
        // A CPU's first record a stack, in a trace whose account shows a
        // loss, or whose CPU's line says one: its switch was overwritten.
        for (header, lost) in [
            (HEADER.replace("6/6", "6/9"), 3),
            (format!("{HEADER}CPU:2 [LOST 3 EVENTS]\n"), 1),
        ] {
            let trace = read(&format!("{header}{stack}{blank}")).expect("reads");
            assert_eq!(trace.events.len(), 1, "{header}");
            assert_eq!(trace.events[0].kind, Kind::Blank);
            assert_eq!(trace.lost(), lost);
        }
        // At a CPU's later record such a stack is refused all the same.
        assert_eq!(
            read(&format!("{}{blank}{stack}", HEADER.replace("6/6", "6/9"))).expect_err("refused"),
            Error::Malformed {
                line: 6,
                fault: Fault::Unpaired
            }
        );
    }

    #[test]
    fn a_stack_without_its_switch_or_a_frame_without_its_stack_is_refused() {
        let switch = "  a-7 [001] d..2. 1.000000: sched_switch: prev_comm=a prev_pid=7 prev_prio=120 prev_state=D ==> next_comm=b next_pid=0 next_prio=120";
        for (lines, fault, line) in [
            // The stack's CPU's last event is no switch.
            (
                format!("{switch}\n  a-7 [002] d..2. 1.000001: <stack trace>\n"),
                Fault::Unpaired,
                6,
            ),
            (
                format!(
                    "{switch}\n  a-7 [001] d..2. 1.000001: drm_vblank_event: crtc=0\n  a-7 [001] d..2. 1.000002: <stack trace>\n"
                ),
                Fault::Unpaired,
                7,
            ),
            // A second stack for one switch.
            (
                format!(
                    "{switch}\n  a-7 [001] d..2. 1.000001: <stack trace>\n => schedule\n  a-7 [001] d..2. 1.000002: <stack trace>\n"
                ),
                Fault::Unpaired,
                8,
            ),
            (" => schedule\n".to_owned(), Fault::Frame, 5),
            (
                format!("{switch}\n  a-7 [001] d..2. 1.000001: <stack trace>\n\n => schedule\n"),
                Fault::Frame,
                8,
            ),
        ] {
            assert_eq!(
                read(&format!("{HEADER}{lines}")).expect_err("refused"),
                Error::Malformed { line, fault },
                "{lines}"
            );
        }
        assert_eq!(
            Fault::Unpaired.to_string(),
            "a kernel stack follows no uninterruptible switch of its CPU"
        );
        assert_eq!(
            Fault::Frame.to_string(),
            "a frame of a kernel stack stands where none begins above it"
        );
    }

    #[test]
    fn the_kernel_s_words_for_lost_events_are_counted() {
        let trace = read(
            "# entries-in-buffer/entries-written: 4/9   #P:12\n\
             ##### CPU 2 buffer started ####\n\
             CPU:2 [LOST 31 EVENTS]\n",
        )
        .expect("reads");
        assert_eq!(trace.lost(), 5 + 2);
        assert_eq!(trace.events, []);
    }

    #[test]
    fn a_line_the_recorder_did_not_make_is_refused_by_its_line() {
        let refused = |line: &str| read(&format!("{HEADER}{line}\n")).expect_err("refused");
        let malformed = |fault| Error::Malformed { line: 5, fault };
        assert_eq!(
            refused("  a-1 [000] 1.000000: irq_handler_entry: irq=171 name=home"),
            malformed(Fault::Event("irq_handler_entry".to_owned()))
        );
        assert_eq!(
            refused("  a-1 [000] 1.000000"),
            malformed(Fault::Line(atomos_frametrace::line::Error::Context))
        );
        for (line, event) in [
            ("suspend_resume: dpm_resume[16] going", "suspend_resume"),
            ("suspend_resume: dpm_resume[x] end", "suspend_resume"),
            ("suspend_resume: dpm_resume 16 end", "suspend_resume"),
            ("suspend_resume: [16] end", "suspend_resume"),
            ("suspend_resume: end", "suspend_resume"),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, noirq bus [resume]",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00 [resume]",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus resume",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus []",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start:  , parent: pci0000:00, [resume]",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_end: e1000e 0000:00:1f.6, err=+1",
                "device_pm_callback_end",
            ),
            (
                "device_pm_callback_end: e1000e 0000:00:1f.6",
                "device_pm_callback_end",
            ),
            ("device_pm_callback_end:  , err=0", "device_pm_callback_end"),
            ("drm_vblank_event: seq=1", "drm_vblank_event"),
            (
                "tracing_mark_write: REALTIME 1798022814.439374482",
                "tracing_mark_write",
            ),
            (
                "tracing_mark_write: hardware-harness wall-clock 9223372036854775808",
                "tracing_mark_write",
            ),
        ] {
            let Error::Malformed {
                fault: Fault::Fields { event: said, .. },
                ..
            } = refused(&format!("  a-1 [000] 1.000000: {line}"))
            else {
                panic!("{line} refused as something else");
            };
            assert_eq!(said, event, "{line}");
        }
        assert_eq!(
            read("# entries-in-buffer/entries-written: 9   #P:4\n").expect_err("refused"),
            Error::Malformed {
                line: 1,
                fault: Fault::Line(atomos_frametrace::line::Error::Account)
            }
        );
        assert_eq!(read("").expect_err("refused"), Error::Unaccounted);
        assert_eq!(
            read(&format!(
                "{HEADER}  a-1 [000] 2.000000: drm_vblank_event: crtc=0\n  a-1 [000] 1.000000: drm_vblank_event: crtc=0\n"
            ))
            .expect_err("refused"),
            Error::Disordered { line: 6 }
        );
        assert_eq!(
            refused("  a-1 [000] 1.000000: irq_handler_entry: x").to_string(),
            "line 5 of the trace: the event irq_handler_entry is none the recorder enables"
        );
    }

    /// Each of `cases`, a line's event and text, refused as the event its
    /// text is not the kernel's for.
    fn refused_as(cases: &[(&str, &str)]) {
        for &(line, event) in cases {
            let refused =
                read(&format!("{HEADER}  a-1 [000] 1.000000: {line}\n")).expect_err("refused");
            let Error::Malformed {
                fault: Fault::Fields { event: said, .. },
                line: 5,
            } = refused
            else {
                panic!("{line} refused as something else: {refused:?}");
            };
            assert_eq!(said, event, "{line}");
        }
    }

    #[test]
    fn a_start_or_a_control_group_s_event_not_as_the_kernel_writes_it_is_refused() {
        refused_as(&[
            (
                "sched_process_exec: filename=/usr/bin/a pid=1",
                "sched_process_exec",
            ),
            (
                "sched_process_exec: filename=/usr/bin/a pid=1 old_pid=x",
                "sched_process_exec",
            ),
            (
                "sched_process_exec: program=/usr/bin/a pid=1 old_pid=1",
                "sched_process_exec",
            ),
            (
                "sched_process_exec: filename=/usr/bin/a old_pid=1",
                "sched_process_exec",
            ),
            (
                "sched_process_exec: filename= pid=1 old_pid=1",
                "sched_process_exec",
            ),
            (
                "sched_process_exec: filename=/usr/bin/a pid=4294967296 old_pid=1",
                "sched_process_exec",
            ),
            ("cgroup_freeze: root=0 id=4 level=1", "cgroup_freeze"),
            (
                "cgroup_freeze: id=4 level=1 path=/user.slice",
                "cgroup_freeze",
            ),
            (
                "cgroup_freeze: root=0 id=4 path=/user.slice",
                "cgroup_freeze",
            ),
            (
                "cgroup_freeze: root=x id=4 level=1 path=/user.slice",
                "cgroup_freeze",
            ),
            (
                "cgroup_freeze: root=0 id=-4 level=1 path=/user.slice",
                "cgroup_freeze",
            ),
            (
                "cgroup_freeze: root=0 id=4 level=x path=/user.slice",
                "cgroup_freeze",
            ),
            (
                "cgroup_freeze: root=0 id=4 level=1 path=user.slice",
                "cgroup_freeze",
            ),
            (
                "cgroup_notify_frozen: root=0 id=4 level=1 path=/user.slice val=2",
                "cgroup_notify_frozen",
            ),
            (
                "cgroup_notify_frozen: root=0 id=4 level=1 path=/user.slice",
                "cgroup_notify_frozen",
            ),
            (
                "cgroup_notify_frozen: root=0 id=4 level=1 path=user.slice val=1",
                "cgroup_notify_frozen",
            ),
        ]);
    }

    #[test]
    fn a_switch_not_as_the_kernel_writes_an_uninterruptible_one_is_refused() {
        refused_as(&[
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=120 prev_state=S ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=120 prev_state=R+ ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: comm=a prev_pid=7 prev_prio=120 prev_state=D ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=120 prev_state=D ==> next_comm=b next_pid=0",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=120 prev_state=D ==> next_comm=b next_pid=x next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=120 prev_state=D ==> next_comm=b next_pid=0 next_prio=+1",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=120 prev_state=D => next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=120 ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_state=D ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_prio=120 prev_state=D ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=7 prev_prio=x prev_state=D ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=-7 prev_prio=120 prev_state=D ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
            (
                "sched_switch: prev_comm=a prev_pid=4294967296 prev_prio=120 prev_state=D ==> next_comm=b next_pid=0 next_prio=120",
                "sched_switch",
            ),
        ]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_reads_or_is_refused_and_what_reads_is_in_time_order(text in "(?s).{0,400}") {
            if let Ok(trace) = read(&text) {
                assert!(trace.events.windows(2).all(|pair| pair[0].time_ns <= pair[1].time_ns));
            }
        }
    }
}
