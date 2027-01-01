// SPDX-License-Identifier: Apache-2.0

//! A line of the file tracefs writes a trace out as, whatever its events
//! (`kernel/trace/trace_output.c`, Linux 6.12):
//!
//! ```text
//! # entries-in-buffer/entries-written: 25/25   #P:4
//!           <idle>-0       [000] d.h1.    83.360107: drm_vblank_event: crtc=0, seq=4977, time=83360083000, high-prec=false
//! CPU:2 [LOST 31 EVENTS]
//!      kworker/3:1-212     [003] d..2.   326.004812: <stack trace>
//!  => schedule_timeout
//! ```
//!
//! -- a comment of the header, one of which accounts for the events
//! written and kept; the kernel's word that events were lost; an event's
//! line: the task's name right-aligned in sixteen columns, a hyphen, its
//! pid, the CPU in brackets, the context's flags where the `irq-info`
//! option keeps them, the time in seconds to the microsecond, the event's
//! name and the event's own text; or a kernel stack an event's
//! `stacktrace` trigger recorded (`trace_stack_print`): a line with the
//! context and [`STACK`] where an event's name would be, and a line ` => `
//! and the function for each of its frames, innermost first. A line that
//! reads as an event's is one, so that a task whose name begins with `=> `
//! is never taken for a frame. Every reader of a trace reads
//! its lines by [`read`] and each event's own text by itself: the frame
//! trace ([`crate::trace`]) and the hardware harness's trace of a resume.
//!
//! Every time a line holds lies within [`LATEST_NS`] of the clock's start,
//! and a line with one beyond is refused: a trace's measures subtract,
//! compare and scale times, and in that range each of their results fits
//! an `i64`.

/// The latest time a line holds, in nanoseconds of its clock: 2^59, a
/// little over eighteen years after boot. The difference of two such
/// times, ten times over, still fits an `i64`.
pub const LATEST_NS: i64 = 1 << 59;

/// What stands for an event's name in the line that begins a kernel
/// stack: the event's line has no text of its own, and the stack's frames
/// follow it ([`Line::Frame`]).
pub const STACK: &str = "<stack trace>";

/// What begins each frame's line of a kernel stack.
const FRAME: &str = " => ";

/// What the header says it counted: its comment's start.
const ACCOUNT: &str = "entries-in-buffer/entries-written:";

/// A line of a trace, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line<'a> {
    /// An empty line.
    Blank,
    /// A comment of the header that counts nothing: the tracer's name, the
    /// columns' legend.
    Header,
    /// The header's account of the events.
    Account {
        /// The events the buffer still held when it was read; fewer than
        /// written where the oldest were overwritten.
        kept: u64,
        /// The events the kernel wrote into its buffer while tracing.
        written: u64,
    },
    /// The kernel's word that events were lost: while the trace was read
    /// (`CPU:2 [LOST 31 EVENTS]`), or because a CPU's buffer overran and
    /// starts later than the others' (`##### CPU 2 buffer started ####`).
    Loss,
    /// An event; the beginning of a kernel stack is one named [`STACK`],
    /// with no text.
    Event(Stamped<'a>),
    /// A frame of the kernel stack begun above it: the function the
    /// kernel names (`io_schedule`), its address where it names none
    /// (`0xffffffffc0a1b2c3`), or `[FTRACE TRAMPOLINE]`.
    Frame(&'a str),
}

/// An event's line: where and when it happened, its name and its own text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamped<'a> {
    /// The name of the task it happened in, as the kernel cut it.
    pub task: &'a str,
    /// The task's thread id.
    pub pid: u32,
    /// The CPU it was recorded on.
    pub cpu: u32,
    /// The context's flags, where the `irq-info` option writes them:
    /// `d.h1.`, interrupts off, a hard interrupt's context, one level of
    /// preemption off ([`Stamped::in_interrupt`]).
    pub flags: Option<&'a str>,
    /// When, on the trace's clock, in nanoseconds; the trace says it to the
    /// microsecond.
    pub time_ns: i64,
    /// The event's name: `drm_vblank_event`, `suspend_resume`.
    pub name: &'a str,
    /// The event's own text, after its name's `": "`.
    pub text: &'a str,
}

atomos_error::error! {
    /// Why a line is none of a trace's.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// It has no task, pid, CPU and time before its event, or a time
        /// beyond [`LATEST_NS`].
        #[error("no task, pid, CPU and time to the microsecond, up to 2^59 ns, before its event")]
        Context,
        /// The header's account of the events does not read.
        #[error("the account of events written and kept is not \"<kept>/<written>   #P:<CPUs>\"")]
        Account,
    }
}

/// Read one line of a trace.
///
/// # Errors
///
/// [`Error::Account`] for a header's account that does not read,
/// [`Error::Context`] for any other line that is no comment, no word of a
/// loss, no event and no frame of a stack in the kernel's format.
pub fn read(line: &str) -> Result<Line<'_>, Error> {
    if let Some(comment) = line.strip_prefix('#') {
        let comment = comment.trim_start();
        return if let Some(counts) = comment.strip_prefix(ACCOUNT) {
            let (kept, written) = accounted(counts).ok_or(Error::Account)?;
            Ok(Line::Account { kept, written })
        } else if is_late_buffer(comment) {
            Ok(Line::Loss)
        } else {
            Ok(Line::Header)
        };
    }
    if line.trim().is_empty() {
        return Ok(Line::Blank);
    }
    if is_loss(line) {
        return Ok(Line::Loss);
    }
    let Some((task, pid, cpu, rest)) = context(line) else {
        return line
            .strip_prefix(FRAME)
            .filter(|frame| !frame.trim().is_empty())
            .map(Line::Frame)
            .ok_or(Error::Context);
    };
    let (flags, time_ns, rest) = stamped(rest).ok_or(Error::Context)?;
    let (name, text) = if rest == STACK {
        (STACK, "")
    } else {
        rest.split_once(": ").ok_or(Error::Context)?
    };
    Ok(Line::Event(Stamped {
        task,
        pid,
        cpu,
        flags,
        time_ns,
        name,
        text,
    }))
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

/// The context's flags after the CPU's bracket, where the `irq-info`
/// option writes them, the time behind them in nanoseconds, and the line
/// after its `": "`.
fn stamped(rest: &str) -> Option<(Option<&str>, i64, &str)> {
    let rest = rest.trim_start();
    let (first, after) = rest.split_once(' ')?;
    let (flags, stamp, after) = if let Some(stamp) = first.strip_suffix(':') {
        (None, stamp, after)
    } else {
        let (stamp, after) = after.trim_start().split_once(' ')?;
        (Some(first), stamp.strip_suffix(':')?, after)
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
    (time_ns <= LATEST_NS).then_some((flags, time_ns, after))
}

impl Stamped<'_> {
    /// Whether the event happened in an interrupt's context, not a task's:
    /// a hard interrupt, a soft one or a non-maskable one, as the flags'
    /// third character says (`h`, `s`, `H` for a hard one within a soft
    /// one, `z` and `Z` for a non-maskable one; `kernel/trace/
    /// trace_output.c`, `trace_print_lat_fmt`). The task it names is then
    /// only the one the interrupt came upon. Without the flags it is not
    /// known, and said as a task's.
    #[must_use]
    pub fn in_interrupt(&self) -> bool {
        self.flags
            .and_then(|flags| flags.chars().nth(2))
            .is_some_and(|context| matches!(context, 'h' | 's' | 'H' | 'z' | 'Z'))
    }
}

/// A decimal number of ASCII digits alone, as the kernel prints `%u`: no
/// sign, no space.
#[must_use]
pub fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A decimal number as the kernel prints `%d`, `%u` and `%lld`: digits,
/// a minus before them where it is negative, nothing else -- Rust's own
/// reading takes a plus too.
#[must_use]
pub fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    let magnitude = text.strip_prefix('-').unwrap_or(text);
    digits(magnitude)?;
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{Error, LATEST_NS, Line, STACK, Stamped, decimal, digits, read};

    #[test]
    fn an_event_s_line_is_read_with_its_context_and_its_own_text() {
        assert_eq!(
            read(
                "   systemd-sleep-4130    [003] .....   386.238016: suspend_resume: dpm_resume_noirq[16] end"
            ),
            Ok(Line::Event(Stamped {
                task: "systemd-sleep",
                pid: 4130,
                cpu: 3,
                flags: Some("....."),
                time_ns: 386_238_016_000,
                name: "suspend_resume",
                text: "dpm_resume_noirq[16] end",
            }))
        );
        // Without the context's flags, and a task whose name holds a
        // bracket, digits and a hyphen.
        assert_eq!(
            read("  a-1 [2]x-7     [001] 1.000002: tracing_mark_write: hello"),
            Ok(Line::Event(Stamped {
                task: "a-1 [2]x",
                pid: 7,
                cpu: 1,
                flags: None,
                time_ns: 1_000_002_000,
                name: "tracing_mark_write",
                text: "hello",
            }))
        );
    }

    #[test]
    fn a_kernel_stack_is_its_event_s_line_and_a_line_for_each_frame() {
        assert_eq!(
            read("     kworker/3:1-212     [003] d..2.   326.004812: <stack trace>"),
            Ok(Line::Event(Stamped {
                task: "kworker/3:1",
                pid: 212,
                cpu: 3,
                flags: Some("d..2."),
                time_ns: 326_004_812_000,
                name: STACK,
                text: "",
            }))
        );
        assert_eq!(read(" => io_schedule"), Ok(Line::Frame("io_schedule")));
        assert_eq!(
            read(" => 0xffffffffc0a1b2c3"),
            Ok(Line::Frame("0xffffffffc0a1b2c3"))
        );
        assert_eq!(
            read(" => [FTRACE TRAMPOLINE]"),
            Ok(Line::Frame("[FTRACE TRAMPOLINE]"))
        );
        // A task whose name begins as a frame does is an event's.
        assert_eq!(
            read(" => fifteen-char-42 [001] 1.000000: tracing_mark_write: x"),
            Ok(Line::Event(Stamped {
                task: "=> fifteen-char",
                pid: 42,
                cpu: 1,
                flags: None,
                time_ns: 1_000_000_000,
                name: "tracing_mark_write",
                text: "x",
            }))
        );
        for line in [
            " => ",
            " =>  ",
            "=> io_schedule",
            " => io_schedule-1 [000] 1.5: x: y",
        ] {
            assert_eq!(read(line), Err(Error::Context), "{line}");
        }
    }

    #[test]
    fn an_event_in_an_interrupt_s_context_is_told_from_a_task_s_by_its_flags() {
        let context = |line: &str| match read(line) {
            Ok(Line::Event(event)) => event.in_interrupt(),
            other => panic!("{other:?}"),
        };
        for (flags, interrupt) in [
            ("d.h1.", true),
            ("d.s2.", true),
            ("d.H2.", true),
            ("d.z1.", true),
            ("d.Z1.", true),
            ("dN.1.", false),
            (".....", false),
        ] {
            assert_eq!(
                context(&format!(
                    "  <idle>-0 [001] {flags} 1.000000: sched_waking: comm=a pid=2"
                )),
                interrupt,
                "{flags}"
            );
        }
        // Without the flags, it is not known: a task's.
        assert!(!context("  a-1 [001] 1.000000: sched_waking: comm=a pid=2"));
    }

    #[test]
    fn the_header_s_comments_and_the_words_of_a_loss_are_told_apart() {
        assert_eq!(read("# tracer: nop"), Ok(Line::Header));
        assert_eq!(read(""), Ok(Line::Blank));
        assert_eq!(
            read("# entries-in-buffer/entries-written: 8698/8700   #P:12"),
            Ok(Line::Account {
                kept: 8698,
                written: 8700
            })
        );
        assert_eq!(read("##### CPU 2 buffer started ####"), Ok(Line::Loss));
        assert_eq!(read("CPU:2 [LOST 31 EVENTS]"), Ok(Line::Loss));
        assert_eq!(read("CPU:2 [LOST EVENTS]"), Ok(Line::Loss));
    }

    #[test]
    fn what_the_kernel_does_not_write_is_refused() {
        assert_eq!(
            read("# entries-in-buffer/entries-written: 9   #P:4"),
            Err(Error::Account)
        );
        for line in [
            "CPU:x [LOST 3 EVENTS]",
            "task-1 [000] 1.5: event: text",
            "task-1 [000] 1.000000 event: text",
            "task [000] 1.000000: event: text",
            "task-1 [000] 1.000000: event",
            "task-1 [000] 576460753.000000: event: text",
        ] {
            assert_eq!(read(line), Err(Error::Context), "{line}");
        }
        assert_eq!(LATEST_NS, 576_460_752_303_423_488);
    }

    #[test]
    fn numbers_are_read_as_the_kernel_prints_them() {
        assert_eq!(digits("042"), Some(42));
        assert_eq!(digits("+1"), None);
        assert_eq!(digits(""), None);
        assert_eq!(decimal::<i32>("-16"), Some(-16));
        assert_eq!(decimal::<i32>("+16"), None);
        assert_eq!(decimal::<u8>("300"), None);
    }
}
