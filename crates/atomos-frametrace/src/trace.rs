// SPDX-License-Identifier: Apache-2.0

//! The kernel's frame trace, as tracefs writes its `trace` file out once
//! the recorder ([`crate::tracefs`]) has stopped it: the events of DRM
//! core's three tracepoints, the recorder's three probes and its marks,
//! each with its task, CPU and time on the trace's clock (`mono`, the
//! clock of DRM's vblank timestamps, so that both are one time line).
//!
//! The format is the kernel's (`kernel/trace/trace_output.c`, Linux 6.12):
//!
//! ```text
//! # entries-in-buffer/entries-written: 25/25   #P:4
//!           <idle>-0       [000] d.h1.    83.360107: drm_vblank_event: crtc=0, seq=4977, time=83360083000, high-prec=false
//! ```
//!
//! -- the task's name right-aligned in sixteen columns, a hyphen, its pid,
//! the CPU in brackets, the context's flags where the `irq-info` option
//! keeps them, the time in seconds to the microsecond, the event's name
//! and the event's own text. [`read`] reads exactly that and refuses
//! everything else with its line: an event the recorder does not enable is
//! not in a trace it made. The header's account of the events written and
//! kept, and the lines the kernel writes where it lost some, are kept for
//! the run's validity ([`Trace::lost`]): a trace that lost an event proves
//! nothing about the frames it lost.
//!
//! Every time a trace holds -- an event's and a blank's own -- lies within
//! [`LATEST_NS`] of the clock's start, and a trace with one beyond is
//! refused: the measures subtract, compare and scale times, and in that
//! range each of their results fits an `i64`.

use crate::marker::{self, Marker};

/// The flag of an atomic commit that only tests a configuration:
/// `DRM_MODE_ATOMIC_TEST_ONLY`.
pub const TEST_ONLY: u32 = 0x0100;

/// The flag of an atomic commit that returns before its flip:
/// `DRM_MODE_ATOMIC_NONBLOCK`.
pub const NONBLOCK: u32 = 0x0200;

/// The latest time a trace holds, in nanoseconds of its clock: 2^59, a
/// little over eighteen years after boot. The difference of two such
/// times, ten times over, still fits an `i64`.
pub const LATEST_NS: i64 = 1 << 59;

/// A trace, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// The events the kernel wrote into its buffer while tracing.
    pub written: u64,
    /// The events the buffer still held when it was read; fewer than
    /// written where the oldest were overwritten.
    pub kept: u64,
    /// The lines in which the kernel said it lost events, or that a CPU's
    /// buffer started after others had overrun theirs.
    pub losses: u64,
    /// The events, in the order of their times.
    pub events: Vec<Event>,
}

/// One event of the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The name of the task it happened in, as the kernel cut it.
    pub task: String,
    /// The task's thread id.
    pub pid: u32,
    /// The CPU it was recorded on.
    pub cpu: u32,
    /// When, on the trace's clock, in nanoseconds; the trace says it to the
    /// microsecond.
    pub time_ns: i64,
    /// What happened.
    pub kind: Kind,
}

/// What an event says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `drm_vblank_event`: a vertical blank, handled.
    Vblank {
        /// The CRTC's index.
        crtc: u32,
        /// The blank's sequence number on that CRTC.
        sequence: u32,
        /// The blank's own time, in nanoseconds of the monotonic clock: the
        /// driver's timestamp, nominal on a virtual display.
        time_ns: i64,
        /// Whether the driver took the time from the hardware's scanout
        /// position rather than from when its interrupt ran.
        high_precision: bool,
    },
    /// `drm_vblank_event_queued`: a client asked to be woken at a blank.
    WaitQueued {
        /// The client's open file, as the kernel prints a pointer: hashed.
        client: String,
        /// The CRTC's index.
        crtc: u32,
        /// The sequence it waits for.
        sequence: u32,
    },
    /// `drm_vblank_event_delivered`: an event sent to a client -- a page
    /// flip that completed, or a vblank wait that ended.
    Delivered {
        /// The client's open file, hashed.
        client: String,
        /// The CRTC's index.
        crtc: u32,
        /// The sequence it was sent at.
        sequence: u32,
    },
    /// The recorder's probe on `drm_atomic_set_fb_for_plane`: a commit
    /// puts a framebuffer on a plane.
    PlaneFramebuffer {
        /// The plane, by its address in the kernel.
        plane: u64,
        /// The framebuffer, by its address; zero takes the plane's away.
        framebuffer: u64,
    },
    /// The recorder's probe on the entry of `drm_mode_atomic_ioctl`: an
    /// atomic commit begins.
    AtomicCommit {
        /// Its flags: [`TEST_ONLY`], [`NONBLOCK`] and the rest of `DRM_MODE_ATOMIC_*`
        /// and `DRM_MODE_PAGE_FLIP_*`. `DRM_MODE_ATOMIC_ALLOW_MODESET`
        /// says a mode may be set, not that one was: modetest asks it of
        /// every commit, so the harness reads a mode set from the blanks'
        /// timing instead ([`crate::run`]).
        flags: u32,
    },
    /// The recorder's probe on the return of `drm_mode_atomic_ioctl`.
    AtomicCommitted {
        /// What it returned: zero, or a negated error number.
        result: i32,
    },
    /// A mark of the harness.
    Marker(Marker),
    /// A line another writer put into `trace_marker`, kept as it is.
    ForeignMarker(String),
}

/// Why a trace does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// What is wrong with a line ([`Error::Malformed`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// It has no task, pid, CPU and time before its event, or a time
    /// beyond [`LATEST_NS`].
    #[error("no task, pid, CPU and time to the microsecond, up to 2^59 ns, before its event")]
    Context,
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
    /// The header's account of the events does not read.
    #[error("the account of events written and kept is not \"<kept>/<written>   #P:<CPUs>\"")]
    Account,
    /// A mark begins as the harness's and says nothing it writes.
    #[error("{0}")]
    Marker(marker::Error),
}

/// What the header says it counted: its line's start.
const ACCOUNT: &str = "entries-in-buffer/entries-written:";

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
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let malformed = |fault| Error::Malformed {
            line: number,
            fault,
        };
        if let Some(comment) = line.strip_prefix('#') {
            let comment = comment.trim_start();
            if let Some(counts) = comment.strip_prefix(ACCOUNT) {
                account = Some(accounted(counts).ok_or(malformed(Fault::Account))?);
            } else if is_late_buffer(comment) {
                losses += 1;
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if is_loss(line) {
            losses += 1;
            continue;
        }
        let event = event(line).map_err(malformed)?;
        if events
            .last()
            .is_some_and(|last| last.time_ns > event.time_ns)
        {
            return Err(Error::Disordered { line: number });
        }
        events.push(event);
    }
    let (kept, written) = account.ok_or(Error::Unaccounted)?;
    Ok(Trace {
        written,
        kept,
        losses,
        events,
    })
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

/// The header's account, `<kept>/<written>   #P:<CPUs>`: kept and written.
fn accounted(counts: &str) -> Option<(u64, u64)> {
    let (counts, cpus) = counts.trim().split_once("#P:")?;
    let (kept, written) = counts.trim_end().split_once('/')?;
    cpus.parse::<u32>().ok()?;
    Some((digits(kept)?, digits(written)?))
}

/// The kernel's annotation that a CPU's buffer starts later than the
/// others', because it overran: `##### CPU 2 buffer started ####`, its
/// first `#` already taken.
fn is_late_buffer(comment: &str) -> bool {
    comment.starts_with("#### CPU ") && comment.ends_with(" buffer started ####")
}

/// The kernel's line for events lost while the trace was read:
/// `CPU:2 [LOST 31 EVENTS]` or, where it cannot count them,
/// `CPU:2 [LOST EVENTS]`.
fn is_loss(line: &str) -> bool {
    line.strip_prefix("CPU:")
        .and_then(|rest| rest.split_once(" [LOST "))
        .is_some_and(|(cpu, said)| {
            digits(cpu).is_some()
                && (said == "EVENTS]"
                    || said
                        .strip_suffix(" EVENTS]")
                        .is_some_and(|count| digits(count).is_some()))
        })
}

/// One event's line.
fn event(line: &str) -> Result<Event, Fault> {
    let (task, pid, cpu, rest) = context(line).ok_or(Fault::Context)?;
    let (time_ns, rest) = stamped(rest).ok_or(Fault::Context)?;
    let (name, text) = rest.split_once(": ").ok_or(Fault::Context)?;
    let kind = match name {
        "drm_vblank_event" => vblank(text),
        "drm_vblank_event_queued" => {
            client_event(text, "drm_vblank_event_queued").map(|(client, crtc, sequence)| {
                Kind::WaitQueued {
                    client,
                    crtc,
                    sequence,
                }
            })
        }
        "drm_vblank_event_delivered" => {
            client_event(text, "drm_vblank_event_delivered").map(|(client, crtc, sequence)| {
                Kind::Delivered {
                    client,
                    crtc,
                    sequence,
                }
            })
        }
        "plane_framebuffer" => plane_framebuffer(text),
        "atomic_commit" => probed(text, "flags=0x")
            .and_then(hexadecimal)
            .and_then(|flags| u32::try_from(flags).ok())
            .map(|flags| Kind::AtomicCommit { flags })
            .ok_or(Fault::Fields {
                event: "atomic_commit",
                expected: "(<where>) flags=0x<hexadecimal>",
            }),
        "atomic_committed" => probed(text, "result=")
            .and_then(decimal)
            .map(|result| Kind::AtomicCommitted { result })
            .ok_or(Fault::Fields {
                event: "atomic_committed",
                expected: "(<where> <- <function>) result=<decimal>",
            }),
        "tracing_mark_write" => match text.parse::<Marker>() {
            Ok(marker) => Ok(Kind::Marker(marker)),
            Err(marker::Error::Foreign) => Ok(Kind::ForeignMarker(text.to_owned())),
            Err(error) => Err(Fault::Marker(error)),
        },
        other => Err(Fault::Event(other.to_owned())),
    }?;
    Ok(Event {
        task: task.to_owned(),
        pid,
        cpu,
        time_ns,
        kind,
    })
}

/// The line's task, pid and CPU, and what follows the CPU's bracket.
///
/// A task's name may hold anything, a bracket and digits too, so the CPU's
/// bracket is the first ` [<digits>] ` whose text before it ends in a
/// hyphen and a pid; the kernel's own format is ambiguous only for a name
/// that itself reads as a pid and a CPU.
fn context(line: &str) -> Option<(&str, u32, u32, &str)> {
    let mut from = 0;
    while let Some(found) = line[from..].find(" [") {
        let at = from + found;
        from = at + 2;
        let Some((cpu, rest)) = line[at + 2..].split_once("] ") else {
            continue;
        };
        let (Some(cpu), Some((task, pid))) = (digits(cpu), line[..at].trim_end().rsplit_once('-'))
        else {
            continue;
        };
        let (Some(pid), Ok(cpu)) = (digits(pid), u32::try_from(cpu)) else {
            continue;
        };
        let Ok(pid) = u32::try_from(pid) else {
            continue;
        };
        return Some((task.trim_start(), pid, cpu, rest));
    }
    None
}

/// The time after the CPU's bracket -- behind the context's flags, where
/// the `irq-info` option writes them -- in nanoseconds, and the line after
/// its `": "`.
fn stamped(rest: &str) -> Option<(i64, &str)> {
    let rest = rest.trim_start();
    let (first, after) = rest.split_once(' ')?;
    let (stamp, after) = if let Some(stamp) = first.strip_suffix(':') {
        (stamp, after)
    } else {
        let (stamp, after) = after.trim_start().split_once(' ')?;
        (stamp.strip_suffix(':')?, after)
    };
    let (seconds, micros) = stamp.split_once('.')?;
    if micros.len() != 6 {
        return None;
    }
    let seconds = i64::try_from(digits(seconds)?).ok()?;
    let micros = i64::try_from(digits(micros)?).ok()?;
    let time_ns = seconds
        .checked_mul(1_000_000_000)?
        .checked_add(micros * 1000)?;
    (time_ns <= LATEST_NS).then_some((time_ns, after))
}

/// `drm_vblank_event`'s text: `crtc=%d, seq=%u, time=%lld, high-prec=%s`.
fn vblank(text: &str) -> Result<Kind, Fault> {
    let fault = Fault::Fields {
        event: "drm_vblank_event",
        expected: "crtc=<n>, seq=<n>, time=<ns up to 2^59>, high-prec=true|false",
    };
    let fields = fields(text, &["crtc", "seq", "time", "high-prec"]).ok_or(fault.clone())?;
    let crtc = decimal(fields[0]);
    let sequence = decimal(fields[1]);
    let time_ns = decimal::<i64>(fields[2]).filter(|time_ns| (0..=LATEST_NS).contains(time_ns));
    let high_precision = match fields[3] {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    match (crtc, sequence, time_ns, high_precision) {
        (Some(crtc), Some(sequence), Some(time_ns), Some(high_precision)) => Ok(Kind::Vblank {
            crtc,
            sequence,
            time_ns,
            high_precision,
        }),
        _ => Err(fault),
    }
}

/// The text of the two events about a client: `file=%p, crtc=%d,
/// seq=%u`.
fn client_event(text: &str, event: &'static str) -> Result<(String, u32, u32), Fault> {
    let fault = Fault::Fields {
        event,
        expected: "file=<pointer>, crtc=<n>, seq=<n>",
    };
    let fields = fields(text, &["file", "crtc", "seq"]).ok_or(fault.clone())?;
    let client = fields[0];
    match (decimal(fields[1]), decimal(fields[2])) {
        (Some(crtc), Some(sequence))
            if !client.is_empty() && !client.contains(char::is_whitespace) =>
        {
            Ok((client.to_owned(), crtc, sequence))
        }
        _ => Err(fault),
    }
}

/// The probe on `drm_atomic_set_fb_for_plane`: `(<where>)
/// plane=0x<hex> framebuffer=0x<hex>`.
fn plane_framebuffer(text: &str) -> Result<Kind, Fault> {
    let fault = Fault::Fields {
        event: "plane_framebuffer",
        expected: "(<where>) plane=0x<hexadecimal> framebuffer=0x<hexadecimal>",
    };
    let pair = probed(text, "plane=0x").and_then(|said| {
        let (plane, framebuffer) = said.split_once(" framebuffer=0x")?;
        Some((hexadecimal(plane)?, hexadecimal(framebuffer)?))
    });
    pair.map(|(plane, framebuffer)| Kind::PlaneFramebuffer { plane, framebuffer })
        .ok_or(fault)
}

/// What a probe's line says after its place, `(<where>) `, and the key
/// its one argument or first argument begins with.
fn probed<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let rest = text.strip_prefix('(')?;
    let (_place, said) = rest.split_once(") ")?;
    said.strip_prefix(key)
}

/// A tracepoint's `key=value` fields, separated by `", "`, holding exactly
/// `keys` in their order: their values.
fn fields<'a>(text: &'a str, keys: &[&str]) -> Option<Vec<&'a str>> {
    let values: Vec<&str> = text
        .split(", ")
        .zip(keys)
        .map(|(field, key)| {
            field
                .strip_prefix(key)
                .and_then(|value| value.strip_prefix('='))
        })
        .collect::<Option<_>>()?;
    (values.len() == keys.len() && text.split(", ").count() == keys.len()).then_some(values)
}

/// A decimal number of ASCII digits alone: no sign, no space.
fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A decimal number as the kernel prints `%d`, `%u` and `%lld`: digits,
/// a minus before them where it is negative, nothing else -- Rust's own
/// reading takes a plus too.
fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    let magnitude = text.strip_prefix('-').unwrap_or(text);
    digits(magnitude)?;
    text.parse().ok()
}

/// A hexadecimal number of ASCII hexadecimal digits alone, as the kernel
/// prints `%llx` after its `0x`.
fn hexadecimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, Event, Fault, Kind, LATEST_NS, read};
    use crate::marker::{Input, Marker};

    /// The header tracefs writes for `nop`, with an account.
    const HEADER: &str = "# tracer: nop\n#\n# entries-in-buffer/entries-written: 9/9   #P:4\n#\n\
        #                                _-----=> irqs-off/BH-disabled\n\
        #           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION\n\
        #              | |         |   |||||     |         |\n";

    /// One of every event, as Linux 6.12 writes them.
    const EVENTS: &str = "\
        frametrace-412     [001] .....    83.351000: tracing_mark_write: frametrace start\n\
          <idle>-0       [000] d.h1.    83.360107: drm_vblank_event: crtc=0, seq=4977, time=83360083000, high-prec=false\n\
         atomos-kms-377     [002] .....    83.361500: atomic_commit: (drm_mode_atomic_ioctl+0x4/0xb90 [drm]) flags=0x201\n\
         atomos-kms-377     [002] .....    83.361510: plane_framebuffer: (drm_atomic_set_fb_for_plane+0x4/0x90 [drm]) plane=0xffff8be1c0f24028 framebuffer=0xffff8be1c3a1d800\n\
         atomos-kms-377     [002] .....    83.361900: atomic_committed: (drm_ioctl_kernel+0xb1/0x110 [drm] <- drm_mode_atomic_ioctl) result=0\n\
         atomos-kms-377     [002] .....    83.362000: drm_vblank_event_queued: file=000000006a2c3f5e, crtc=0, seq=4978\n\
          <idle>-0       [000] d.h1.    83.376774: drm_vblank_event_delivered: file=000000006a2c3f5e, crtc=0, seq=4978\n\
        kworker/u8:2-events-90 [003] .....    83.380000: tracing_mark_write: hello from elsewhere\n\
        frametrace-413     [001] .....    83.400000: tracing_mark_write: frametrace input key\n";

    #[test]
    fn every_event_the_recorder_enables_reads() {
        let trace = read(&format!("{HEADER}{EVENTS}")).expect("the trace reads");
        assert_eq!((trace.written, trace.kept, trace.losses), (9, 9, 0));
        assert_eq!(trace.lost(), 0);
        let kinds: Vec<&Kind> = trace.events.iter().map(|event| &event.kind).collect();
        assert_eq!(
            kinds,
            [
                &Kind::Marker(Marker::Start),
                &Kind::Vblank {
                    crtc: 0,
                    sequence: 4977,
                    time_ns: 83_360_083_000,
                    high_precision: false,
                },
                &Kind::AtomicCommit { flags: 0x201 },
                &Kind::PlaneFramebuffer {
                    plane: 0xffff_8be1_c0f2_4028,
                    framebuffer: 0xffff_8be1_c3a1_d800,
                },
                &Kind::AtomicCommitted { result: 0 },
                &Kind::WaitQueued {
                    client: "000000006a2c3f5e".to_owned(),
                    crtc: 0,
                    sequence: 4978,
                },
                &Kind::Delivered {
                    client: "000000006a2c3f5e".to_owned(),
                    crtc: 0,
                    sequence: 4978,
                },
                &Kind::ForeignMarker("hello from elsewhere".to_owned()),
                &Kind::Marker(Marker::Input(Input::Key)),
            ]
        );
        assert_eq!(
            trace.events[1],
            Event {
                task: "<idle>".to_owned(),
                pid: 0,
                cpu: 0,
                time_ns: 83_360_107_000,
                kind: trace.events[1].kind.clone(),
            }
        );
        assert_eq!(trace.events[2].task, "atomos-kms");
        assert_eq!(trace.events[7].task, "kworker/u8:2-events");
        assert_eq!(trace.events[7].pid, 90);
    }

    #[test]
    fn a_trace_without_the_context_s_flags_reads_as_well() {
        let trace = read(&format!(
            "{HEADER}  <idle>-0       [000]    83.360107: drm_vblank_event: crtc=1, seq=7, time=83360083000, high-prec=true\n"
        ))
        .expect("the trace reads");
        assert_eq!(
            trace.events[0].kind,
            Kind::Vblank {
                crtc: 1,
                sequence: 7,
                time_ns: 83_360_083_000,
                high_precision: true,
            }
        );
    }

    #[test]
    fn a_negative_result_is_the_error_a_commit_returned() {
        let trace = read(&format!(
            "{HEADER} kms-1 [000] .....  1.000000: atomic_committed: (drm_ioctl_kernel+0xb1/0x110 <- drm_mode_atomic_ioctl) result=-22\n"
        ))
        .expect("the trace reads");
        assert_eq!(trace.events[0].kind, Kind::AtomicCommitted { result: -22 });
    }

    #[test]
    fn the_kernel_s_words_for_lost_events_are_counted() {
        let trace = read(
            "# entries-in-buffer/entries-written: 140080/250645   #P:4\n\
             ##### CPU 2 buffer started ####\n\
             CPU:2 [LOST 31 EVENTS]\n\
             CPU:3 [LOST EVENTS]\n",
        )
        .expect("the trace reads");
        assert_eq!(
            (trace.kept, trace.written, trace.losses),
            (140_080, 250_645, 3)
        );
        assert_eq!(trace.lost(), 250_645 - 140_080 + 3);
    }

    #[test]
    fn an_empty_line_between_events_is_none() {
        let trace = read(&format!(
            "{HEADER} a-1 [000] .....  1.000000: tracing_mark_write: frametrace start\n\n   \n \
             a-1 [000] .....  1.000001: tracing_mark_write: frametrace stop\n"
        ))
        .expect("the trace reads");
        assert_eq!(trace.events.len(), 2);
    }

    #[test]
    fn a_loss_beyond_counting_is_the_most_there_is() {
        let trace = read(
            "# entries-in-buffer/entries-written: 0/18446744073709551615   #P:1\n\
             CPU:0 [LOST EVENTS]\n",
        )
        .expect("the trace reads");
        assert_eq!(trace.lost(), u64::MAX);
    }

    #[test]
    fn the_latest_time_a_trace_holds_is_read() {
        let trace = read(&format!(
            "{HEADER} a-1 [000] .....  576460752.303423: drm_vblank_event: crtc=0, seq=1, time=576460752303423488, high-prec=true\n"
        ))
        .expect("the trace reads");
        assert_eq!(trace.events[0].time_ns, 576_460_752_303_423_000);
        assert_eq!(
            trace.events[0].kind,
            Kind::Vblank {
                crtc: 0,
                sequence: 1,
                time_ns: LATEST_NS,
                high_precision: true,
            }
        );
    }

    #[test]
    fn a_trace_that_does_not_account_for_its_events_is_refused() {
        assert_eq!(read(EVENTS), Err(Error::Unaccounted));
        assert_eq!(
            read("# entries-in-buffer/entries-written: 9   #P:4\n"),
            Err(Error::Malformed {
                line: 1,
                fault: Fault::Account,
            })
        );
        for account in ["9/x   #P:4", "9/9", "9/9   #P:x"] {
            assert_eq!(
                read(&format!("# entries-in-buffer/entries-written: {account}\n")),
                Err(Error::Malformed {
                    line: 1,
                    fault: Fault::Account,
                }),
                "{account}"
            );
        }
        assert!(
            Error::Unaccounted
                .to_string()
                .contains("so a loss could not be seen")
        );
    }

    #[test]
    fn an_event_earlier_than_the_one_before_it_is_refused() {
        let text = format!(
            "{HEADER} a-1 [000] .....  2.000000: tracing_mark_write: frametrace start\n \
             a-1 [000] .....  1.999999: tracing_mark_write: frametrace stop\n"
        );
        assert_eq!(read(&text), Err(Error::Disordered { line: 9 }));
        assert_eq!(
            Error::Disordered { line: 9 }.to_string(),
            "line 9 of the trace is earlier than the line before it"
        );
    }

    #[test]
    fn a_line_that_is_no_event_is_refused_with_its_number_and_why() {
        let cases = [
            ("no context at all", Fault::Context),
            (
                " a-1 [000] .....  1.00000: tracing_mark_write: x",
                Fault::Context,
            ),
            (
                " a-1 [000] .....  1.000000 tracing_mark_write: x",
                Fault::Context,
            ),
            (
                " a-1 [000] .....  1.000000: tracing_mark_write x",
                Fault::Context,
            ),
            (
                " a-x [000] .....  1.000000: tracing_mark_write: x",
                Fault::Context,
            ),
            (
                " a-1 [00x] .....  1.000000: tracing_mark_write: x",
                Fault::Context,
            ),
            (
                " a-99999999999 [000] .....  1.000000: tracing_mark_write: x",
                Fault::Context,
            ),
            (
                " a-1 [99999999999] .....  1.000000: tracing_mark_write: x",
                Fault::Context,
            ),
            (
                " a-1 [000] .....  99999999999999.000000: tracing_mark_write: x",
                Fault::Context,
            ),
            (
                " a-1 [000] .....  576460752.303424: tracing_mark_write: x",
                Fault::Context,
            ),
            (" a-1 [000] .....", Fault::Context),
            (
                " a-1 [000 .....  1.000000: tracing_mark_write: x",
                Fault::Context,
            ),
            (" a-1 [000] ..... 1.000000", Fault::Context),
            (
                " a-1 [000] .....  1.000000: sched_switch: prev_comm=a",
                Fault::Event("sched_switch".to_owned()),
            ),
            (
                " a-1 [000] .....  1.000000: tracing_mark_write: frametrace begin",
                Fault::Marker(crate::marker::Error::Unknown("begin".to_owned())),
            ),
        ];
        for (line, fault) in cases {
            assert_eq!(
                read(&format!("{HEADER}{line}\n")),
                Err(Error::Malformed { line: 8, fault }),
                "{line}"
            );
        }
        assert_eq!(
            Error::Malformed {
                line: 8,
                fault: Fault::Event("sched_switch".to_owned()),
            }
            .to_string(),
            "line 8 of the trace: the event sched_switch is none the recorder enables"
        );
        assert_eq!(
            Fault::Context.to_string(),
            "no task, pid, CPU and time to the microsecond, up to 2^59 ns, before its event"
        );
        assert_eq!(
            Fault::Account.to_string(),
            "the account of events written and kept is not \"<kept>/<written>   #P:<CPUs>\""
        );
        assert_eq!(
            Fault::Marker(crate::marker::Error::Foreign).to_string(),
            "a mark of the harness begins with \"frametrace \""
        );
    }

    #[test]
    fn a_task_named_like_a_cpu_s_bracket_is_read_up_to_the_real_one() {
        let trace = read(&format!(
            "{HEADER} odd [7] name-12 [001] .....  1.000000: tracing_mark_write: frametrace stop\n"
        ))
        .expect("the trace reads");
        assert_eq!(
            (
                trace.events[0].task.as_str(),
                trace.events[0].pid,
                trace.events[0].cpu
            ),
            ("odd [7] name", 12, 1)
        );
    }

    #[test]
    fn an_event_s_text_that_is_not_the_kernel_s_is_refused() {
        let wrong = [
            ("drm_vblank_event", "crtc=0, seq=1, time=5"),
            ("drm_vblank_event", "crtc=0, seq=1, time=5, high-prec=maybe"),
            ("drm_vblank_event", "crtc=-1, seq=1, time=5, high-prec=true"),
            ("drm_vblank_event", "crtc=0, seq=x, time=5, high-prec=true"),
            ("drm_vblank_event", "crtc=0, seq=1, time=x, high-prec=true"),
            ("drm_vblank_event", "crtc=0, seq=1, time=-1, high-prec=true"),
            (
                "drm_vblank_event",
                "crtc=0, seq=1, time=576460752303423489, high-prec=true",
            ),
            (
                "drm_vblank_event",
                "crtc=0, seq=1, time=5, high-prec=true, extra=1",
            ),
            (
                "drm_vblank_event",
                "crtc=0, sequence=1, time=5, high-prec=true",
            ),
            ("drm_vblank_event", "crtc0, seq=1, time=5, high-prec=true"),
            ("drm_vblank_event_queued", "file=, crtc=0, seq=1"),
            ("drm_vblank_event_queued", "file=a b, crtc=0, seq=1"),
            ("drm_vblank_event_queued", "file=ab, crtc=x, seq=1"),
            ("drm_vblank_event_delivered", "file=ab, crtc=0, seq=-1"),
            ("drm_vblank_event_delivered", "file=ab, crtc=0"),
            ("plane_framebuffer", "plane=0x1 framebuffer=0x2"),
            ("plane_framebuffer", "(x) plane=0x1"),
            ("plane_framebuffer", "(x) plane=0xg framebuffer=0x2"),
            ("plane_framebuffer", "(x) plane=0x1 framebuffer=0xg"),
            ("plane_framebuffer", "(x)plane=0x1 framebuffer=0x2"),
            ("atomic_commit", "(x) flags=0x"),
            ("atomic_commit", "(x) flags=0x+1"),
            ("atomic_commit", "(x) flags=0x100000000"),
            ("atomic_commit", "(x) flags=12"),
            ("plane_framebuffer", "(x) plane=0x1 framebuffer=0x+2"),
            ("drm_vblank_event", "crtc=+0, seq=1, time=5, high-prec=true"),
            (
                "plane_framebuffer",
                "(x) plane=0x10000000000000000 framebuffer=0x2",
            ),
            ("atomic_committed", "(x <- y) result=zero"),
            ("atomic_committed", "(x <- y) result="),
            ("atomic_committed", "(x <- y) result=2147483648"),
        ];
        for (event, text) in wrong {
            let read = read(&format!(
                "{HEADER} a-1 [000] .....  1.000000: {event}: {text}\n"
            ));
            assert!(
                matches!(read, Err(Error::Malformed { line: 8, fault: Fault::Fields { event: said, .. } }) if said == event),
                "{event}: {text}: {read:?}"
            );
        }
        assert_eq!(
            Fault::Fields {
                event: "atomic_commit",
                expected: "(<where>) flags=0x<hexadecimal>",
            }
            .to_string(),
            "the atomic_commit event's text is not \"(<where>) flags=0x<hexadecimal>\""
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_never_panics(text in any::<String>()) {
            let _ = read(&text);
        }

        #[test]
        fn any_line_after_a_header_is_read_or_refused(line in "[ -~]{0,160}") {
            let _ = read(&format!("{HEADER}{line}\n"));
        }
    }
}
