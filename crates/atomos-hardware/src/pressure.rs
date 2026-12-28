// SPDX-License-Identifier: Apache-2.0

//! How much of the time work waited for a resource -- the processor,
//! memory, I/O, interrupts -- as the kernel's pressure stall information
//! says it (PSI, the kernel's `Documentation/accounting/psi.rst`): the
//! machine's in `/proc/pressure/{cpu,memory,io,irq}` ([`machine`]), a
//! control group's in its `cpu.pressure`, `memory.pressure` and
//! `io.pressure` ([`crate::cgroups::pressure`]), both in the one form
//! [`read`] takes; and a [`Trigger`] that the kernel wakes when a stall
//! reaches its threshold within its window, which atomos's event loop
//! waits on ([`Trigger::into_source`]), so that nothing reads pressure at
//! rest (roadmap M7.93; M7.80's form).
//!
//! **Waiting, not use.** `some` is the share of the time in which at least
//! one task waited for the resource, `full` the share in which every task
//! that was not idle waited at once -- the time the machine got nothing
//! done for it. Each line says the share over the last 10, 60 and 300
//! seconds ([`Stalls`]) and the total waited since the machine started.
//! The machine's `irq` says only `full`; its `cpu` says `full` as nought
//! since Linux 5.13, which writes it for the groups' sake.
//!
//! **What PSI does not see.** A task that waits in the kernel for a file
//! system's reservation, a mutex or a condition variable that is not I/O
//! is in state D without being counted here: the load beside the runnable
//! count says it ([`crate::usage::Load`]), and the task walk who it is
//! ([`crate::processes`]).
//!
//! **A trigger without privilege.** Since Linux 6.5 ("sched/psi: Allow
//! unprivileged polling of N*2s period") a process without
//! `CAP_SYS_RESOURCE` may arm a trigger on the machine's files whose window
//! is a multiple of two seconds, the period at which the kernel takes its
//! averages; the files are `0666` (Linux 6.12, observed). A control
//! group's files are `0644`, root's: no trigger is armed there. So a
//! [`Window`] is two, four, six, eight or ten seconds, and nothing else.
//!
//! **Its first wake-ups are not judged.** Linux wakes an unprivileged
//! trigger soon after it is armed without the stall it watches: measured
//! on a build VM on 2026-12-28 (Linux 6.12.122), a trigger of `memory full`
//! 2 s in 2 s woke once while the total grew by 4 ms in nine seconds, one
//! of `io some` 1 s in 2 s twice. The cause, read in kernel/sched/psi.c of
//! Debian's 6.12.122 source: `psi_trigger_create` starts the trigger's
//! window (`window_reset`) from `group->total[PSI_POLL]`, the total of the
//! privileged polling, which only a privileged trigger's worker adds to --
//! nought, or stale, where none ever ran -- while an unprivileged trigger
//! is judged on `total[PSI_AVGS]` (`t->aggregator`, `update_triggers`). So
//! the growth of its first window holds every stall since the machine
//! started, and `window_update` carries that growth on as the window's
//! `prev_growth` through the window after. Counted from the code:
//!
//! - a growth so made can be found only at the averages' updates -- every
//!   two seconds and a tick (`psi_period`), a late one followed by the next
//!   on its time, so sooner -- within a window of the arming (the first
//!   window), at the first update with new stall past it (the first
//!   reset), and at the updates within a window of that reset (the second
//!   window, where `prev_growth` is interpolated in); the reset after it
//!   takes its `prev_growth` from honest totals;
//! - the kernel wakes a trigger at most once a window (`last_event_time`),
//!   a found growth waiting as `pending_event` until it may;
//! - so the first window gives at most two wake-ups (one at once, one held
//!   past the window), the first reset and the second window at most two
//!   more: at most four in all ([`UNJUDGED`]), whatever the window.
//!
//! Every such wake-up comes before any that is the stall's alone, so a
//! trigger's first [`UNJUDGED`] wake-ups after its arming are not
//! judged ([`Trigger::judged`]): none of them is ever taken for a stall
//! reached. The price, by construction: a stall that the kernel's first
//! four wake-ups would have told is not told; one that lasts is told from
//! the fifth on, four windows later and an averaging update after each --
//! two seconds and a tick apart at the least, later where the kernel's
//! averaging runs late. Linux 7.3, which atomos boots, was not read (no
//! source of it on the build machines); where it starts the
//! window honestly, the wake-ups left unjudged are the stall's, and the
//! price is the same.
//!
//! What a reading costs is measurement 0464's: the kernel sums its state
//! of every processor at each read, 14 to 17 us a file on a build VM of 64
//! processors (`irq`'s one line 3 to 4 us), so some 2 us on a machine of
//! eight.

use std::cell::Cell;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use crate::kernel_file::{self, Error, Unlike};

/// The most a pressure file says: two lines of the kernel's form.
const BOUND: usize = 256;

/// A resource work waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// The processor: runnable, but another ran (`cpu`).
    Processor,
    /// Memory: waiting for reclaim, for a page read back, for swap
    /// (`memory`).
    Memory,
    /// I/O: waiting for a block device's answer (`io`).
    Io,
    /// Interrupts: the processor's time taken by hard and soft interrupts
    /// (`irq`), the machine's alone, `full` alone.
    Interrupts,
}

impl Resource {
    /// Every resource, in the kernel's order.
    pub const ALL: [Self; 4] = [Self::Processor, Self::Memory, Self::Io, Self::Interrupts];

    /// Its name in the kernel's files: `cpu`, `memory`, `io`, `irq`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Processor => "cpu",
            Self::Memory => "memory",
            Self::Io => "io",
            Self::Interrupts => "irq",
        }
    }
}

/// A share of the time, in hundredths of a percent -- two decimals, as the
/// kernel writes it -- from nought to 10,000, all of the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Share(u16);

impl Share {
    /// All of the time.
    pub const ALL: Self = Self(10_000);

    /// `hundredths` of a percent, where it is at most all of the time.
    #[must_use]
    pub const fn of_hundredths(hundredths: u16) -> Option<Self> {
        if hundredths <= Self::ALL.0 {
            Some(Self(hundredths))
        } else {
            None
        }
    }

    /// In hundredths of a percent.
    #[must_use]
    pub const fn hundredths(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Share {
    /// As the kernel writes it: `12.34`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{:02}", self.0 / 100, self.0 % 100)
    }
}

/// One line of a pressure file: how much of the time was waited, over the
/// last 10, 60 and 300 seconds, and how long in all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stalls {
    /// Over the last 10 seconds, taken every two (`avg10`).
    pub avg10: Share,
    /// Over the last 60 seconds (`avg60`).
    pub avg60: Share,
    /// Over the last 300 seconds (`avg300`).
    pub avg300: Share,
    /// How long was waited since the machine started, or the group was
    /// made (`total`, in microseconds).
    pub total: Duration,
}

/// A pressure file: its `some` and its `full` line, each where it says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pressure {
    /// The share of the time in which at least one task waited.
    pub some: Option<Stalls>,
    /// The share of the time in which every task that was not idle waited
    /// at once.
    pub full: Option<Stalls>,
}

/// The pressure `text` says, as the kernel writes a pressure file: a
/// `some` line, a `full` line, or both in that order, each
/// `<some|full> avg10=<share> avg60=<share> avg300=<share> total=<us>`,
/// each share with two decimals.
///
/// # Errors
///
/// What is not that form, said: a line of another kind, one given twice or
/// out of order, a share without its two decimals or over 100.00, a total
/// that is no count of microseconds, or no line at all.
pub fn read(text: &str) -> Result<Pressure, Unlike> {
    let mut pressure = Pressure::default();
    for line in text.lines() {
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        let slot = match kind {
            "some" if pressure.some.is_none() && pressure.full.is_none() => &mut pressure.some,
            "full" if pressure.full.is_none() => &mut pressure.full,
            _ => {
                return Err(format!(
                    "`{}` is no line of a pressure file in its place",
                    line.escape_debug()
                )
                .into());
            }
        };
        *slot = Some(stalls(rest).ok_or_else(|| {
            format!(
                "`{}` is no `avg10=`, `avg60=`, `avg300=` and `total=` as the kernel writes them",
                rest.escape_debug()
            )
        })?);
    }
    if pressure.some.is_none() && pressure.full.is_none() {
        return Err("it says no `some` and no `full` line".into());
    }
    Ok(pressure)
}

/// A line's figures, after its kind.
fn stalls(text: &str) -> Option<Stalls> {
    let mut words = text.split(' ');
    let mut share = |key: &str| share(words.next()?.strip_prefix(key)?);
    let avg10 = share("avg10=")?;
    let avg60 = share("avg60=")?;
    let avg300 = share("avg300=")?;
    let total = words.next()?.strip_prefix("total=")?;
    if words.next().is_some() || !total.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(Stalls {
        avg10,
        avg60,
        avg300,
        total: Duration::from_micros(total.parse().ok()?),
    })
}

/// A share as the kernel writes it, `<percent>.<two decimals>`.
fn share(text: &str) -> Option<Share> {
    let (whole, hundredths) = text.split_once('.')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(whole) || hundredths.len() != 2 || !digits(hundredths) || whole.len() > 3 {
        return None;
    }
    let whole: u16 = whole.parse().ok()?;
    let hundredths: u16 = hundredths.parse().ok()?;
    Share::of_hundredths(whole.checked_mul(100)?.checked_add(hundredths)?)
}

/// The path of the machine's pressure file of `resource`, under `root`.
fn machine_path(root: &Path, resource: Resource) -> PathBuf {
    root.join("proc/pressure").join(resource.word())
}

/// The machine's pressure of `resource` (`/proc/pressure/<resource>`, under
/// `root`).
///
/// # Errors
///
/// What reading it met ([`kernel_file::read`]): [`Error::Gone`] where the
/// kernel keeps no pressure (`psi=0`, or a kernel without it, or `irq`
/// without its accounting), [`Error::Malformed`] where it is not
/// [`read`]'s form.
pub fn machine(root: &Path, resource: Resource) -> Result<Pressure, Error> {
    let path = machine_path(root, resource);
    let text = kernel_file::read(&path, BOUND)?;
    read(&text).map_err(|why| Error::malformed(&path, why))
}

/// The line of a resource a trigger watches: the machine's `irq` has its
/// `full` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Watched {
    /// At least one task waited for the processor.
    ProcessorSome,
    /// Every task waited for the processor at once: in a group; the
    /// machine's is always nought.
    ProcessorFull,
    /// At least one task waited for memory.
    MemorySome,
    /// Every task waited for memory at once.
    MemoryFull,
    /// At least one task waited for I/O.
    IoSome,
    /// Every task waited for I/O at once.
    IoFull,
    /// The processors' time was taken by interrupts.
    InterruptsFull,
}

impl Watched {
    /// The resource and the line, as the kernel names them.
    #[must_use]
    pub const fn names(self) -> (Resource, &'static str) {
        match self {
            Self::ProcessorSome => (Resource::Processor, "some"),
            Self::ProcessorFull => (Resource::Processor, "full"),
            Self::MemorySome => (Resource::Memory, "some"),
            Self::MemoryFull => (Resource::Memory, "full"),
            Self::IoSome => (Resource::Io, "some"),
            Self::IoFull => (Resource::Io, "full"),
            Self::InterruptsFull => (Resource::Interrupts, "full"),
        }
    }
}

/// A trigger's window: the span over which the kernel adds up the stall,
/// a multiple of the two seconds an unprivileged trigger is bound to, up
/// to the kernel's longest, ten.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Window {
    /// Two seconds.
    Two,
    /// Four seconds.
    Four,
    /// Six seconds.
    Six,
    /// Eight seconds.
    Eight,
    /// Ten seconds.
    Ten,
}

impl Window {
    /// Its length.
    #[must_use]
    pub const fn length(self) -> Duration {
        Duration::from_secs(match self {
            Self::Two => 2,
            Self::Four => 4,
            Self::Six => 6,
            Self::Eight => 8,
            Self::Ten => 10,
        })
    }
}

/// How long work must have waited within a window for a trigger to fire:
/// at least a microsecond, at most the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Threshold {
    /// The stall, in microseconds.
    stall: u64,
    /// The window.
    window: Window,
}

impl Threshold {
    /// `stall` within `window`, where it is a microsecond or more and at
    /// most the window, as the kernel takes it (psi.rst, "Userspace
    /// monitor usage"); a part of a microsecond is not counted.
    #[must_use]
    pub fn new(stall: Duration, window: Window) -> Option<Self> {
        let micros = u64::try_from(stall.as_micros()).ok()?;
        (micros >= 1 && stall <= window.length()).then_some(Self {
            stall: micros,
            window,
        })
    }

    /// The stall.
    #[must_use]
    pub const fn stall(self) -> Duration {
        Duration::from_micros(self.stall)
    }

    /// The window.
    #[must_use]
    pub const fn window(self) -> Window {
        self.window
    }
}

/// A trigger armed on the machine's pressure: the kernel says `POLLPRI` of
/// its descriptor once its stall is reached within its window, at most once
/// a window, and the trigger lives as long as the descriptor.
#[derive(Debug)]
pub struct Trigger {
    /// The pressure file, opened to be written and waited on.
    file: File,
    /// What it watches.
    watched: Watched,
    /// When it fires.
    threshold: Threshold,
    /// The wake-ups asked of it so far, up to [`UNJUDGED`].
    heard: Cell<u8>,
}

/// The wake-ups after its arming a trigger does not judge: the most the
/// kernel's stale start of its window can make (the module's "Its first
/// wake-ups are not judged").
pub const UNJUDGED: u8 = 4;

impl Trigger {
    /// A trigger on the machine's `watched` line (`/proc/pressure/<resource>`
    /// under `root`), firing when `threshold`'s stall is reached within its
    /// window: the file opened to be read and written, and the line
    /// `<some|full> <stall us> <window us>` written to it with its closing
    /// NUL (the kernel takes the last byte written for its end).
    ///
    /// # Errors
    ///
    /// What opening or writing the file met ([`Error::of`]): [`Error::Gone`]
    /// where the kernel keeps no pressure, [`Error::Refused`] where a
    /// kernel before 6.5 asks a privilege of an unprivileged trigger,
    /// [`Error::File`] where it refuses the trigger itself (`EINVAL` -- a
    /// line the file does not have, as `irq`'s `some` --, `EBUSY`).
    pub fn arm(root: &Path, watched: Watched, threshold: Threshold) -> Result<Self, Error> {
        let (resource, line) = watched.names();
        let path = machine_path(root, resource);
        let window = threshold.window.length().as_micros();
        let written = format!("{line} {} {window}\0", threshold.stall);
        let file = armed(&path, written.as_bytes()).map_err(|source| Error::of(&path, source))?;
        Ok(Self {
            file,
            watched,
            threshold,
            heard: Cell::new(0),
        })
    }

    /// Whether a wake-up of it, asked once each, is judged: none of the
    /// first [`UNJUDGED`] after its arming, which the kernel may
    /// make of the stall before it (the module's "Its first wake-ups are
    /// not judged"); every later one, the kernel's for its stall reached.
    /// Nothing is read.
    #[must_use]
    pub fn judged(&self) -> bool {
        let heard = self.heard.get();
        if heard >= UNJUDGED {
            return true;
        }
        self.heard.set(heard + 1);
        false
    }

    /// What it watches.
    #[must_use]
    pub const fn watched(&self) -> Watched {
        self.watched
    }

    /// When it fires.
    #[must_use]
    pub const fn threshold(&self) -> Threshold {
        self.threshold
    }

    /// The trigger as a source of atomos's event loop: ready when the
    /// kernel says it fired (`EPOLLPRI`), its callback handed a
    /// [`atomos_event_loop::Readiness`] that says nothing of it -- there is
    /// nothing to read --, and never woken at rest. Its holder keeps
    /// another handle of the same trigger and asks it in the callback
    /// whether the wake-up is [`Trigger::judged`].
    #[must_use]
    pub const fn into_source(
        trigger: Rc<Self>,
    ) -> atomos_event_loop::Generic<Rc<Self>, std::io::Error> {
        atomos_event_loop::Generic::priority(trigger)
    }
}

/// The pressure file at `path` opened to be read and written, `line`
/// written to it.
fn armed(path: &Path, line: &[u8]) -> Result<File, std::io::Error> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    file.write_all(line)?;
    Ok(file)
}

impl AsFd for Trigger {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's form (psi.rst; `psi_show` of
    //! kernel/sched/psi.c as its output reads), and the trigger to the line
    //! the kernel takes, on a stand-in file; the kernel's own trigger is
    //! the QEMU test's (`a_pressure_trigger_fires_under_a_squeeze_and_never_at_rest`).

    use std::path::Path;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        Pressure, Resource, Share, Stalls, Threshold, Trigger, Watched, Window, machine, read,
    };
    use crate::kernel_file::Error;

    /// `/proc/pressure/memory` of a squeezed machine, as Linux 6.12 wrote it.
    const SQUEEZED: &str = "some avg10=37.12 avg60=9.80 avg300=2.07 total=48213397\n\
                            full avg10=21.40 avg60=5.31 avg300=1.11 total=27006150\n";

    /// A share of `hundredths`.
    fn share(hundredths: u16) -> Share {
        Share::of_hundredths(hundredths).expect("a share")
    }

    /// Verifies: REQ-OBSERVE-384, REQ-OBSERVE-383. Technique: partition.
    /// Oracle: specification (psi.rst: a `some` line, a `full` line).
    #[test]
    fn a_pressure_file_says_its_some_and_full_lines() {
        assert_eq!(
            read(SQUEEZED),
            Ok(Pressure {
                some: Some(Stalls {
                    avg10: share(3712),
                    avg60: share(980),
                    avg300: share(207),
                    total: Duration::from_micros(48_213_397),
                }),
                full: Some(Stalls {
                    avg10: share(2140),
                    avg60: share(531),
                    avg300: share(111),
                    total: Duration::from_micros(27_006_150),
                }),
            })
        );
        // The machine's `irq`: `full` alone.
        let irq = read("full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n").expect("read");
        assert_eq!(
            (irq.some, irq.full.map(|full| full.total)),
            (None, Some(Duration::ZERO))
        );
        let some = read("some avg10=100.00 avg60=0.01 avg300=0.00 total=1").expect("read");
        assert_eq!(some.some.map(|line| line.avg10), Some(Share::ALL));
        assert_eq!(some.full, None);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, boundary, syntax.
    /// Oracle: specification (the kernel's one form, refused otherwise).
    #[test]
    fn what_is_not_the_kernel_s_form_is_refused_with_its_line() {
        for (unread, why) in [
            ("", "it says no `some` and no `full` line"),
            (
                "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\nsome avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                "`some avg10=0.00 avg60=0.00 avg300=0.00 total=0` is no line of a pressure file in its place",
            ),
            (
                "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nsome avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                "`some avg10=0.00 avg60=0.00 avg300=0.00 total=0` is no line of a pressure file in its place",
            ),
            (
                "half avg10=0.00\n",
                "`half avg10=0.00` is no line of a pressure file in its place",
            ),
            (
                "some avg10=0.0 avg60=0.00 avg300=0.00 total=0\n",
                "`avg10=0.0 avg60=0.00 avg300=0.00 total=0` is no `avg10=`, `avg60=`, `avg300=` and `total=` as the kernel writes them",
            ),
        ] {
            assert_eq!(read(unread), Err(why.into()), "{unread:?}");
        }
        for unread in [
            "some avg10=100.01 avg60=0.00 avg300=0.00 total=0",
            "some avg10=1000.00 avg60=0.00 avg300=0.00 total=0",
            "some avg10=.50 avg60=0.00 avg300=0.00 total=0",
            "some avg10=-1.00 avg60=0.00 avg300=0.00 total=0",
            "some avg10=1.0a avg60=0.00 avg300=0.00 total=0",
            "some avg10=1 avg60=0.00 avg300=0.00 total=0",
            "some avg60=0.00 avg10=0.00 avg300=0.00 total=0",
            "some avg10=0.00 avg60=0.00 avg300=0.00",
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=+1",
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=18446744073709551616",
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=1 more=2",
            "some avg10=0.00  avg60=0.00 avg300=0.00 total=1",
        ] {
            assert!(read(unread).is_err(), "{unread:?}");
        }
    }

    /// Verifies: REQ-OBSERVE-384. Technique: partition, boundary. Oracle:
    /// specification (a share is a percent with two decimals, at most
    /// 100.00).
    #[test]
    fn a_share_is_at_most_all_of_the_time_and_written_as_the_kernel_writes_it() {
        assert_eq!(Share::of_hundredths(10_001), None);
        assert_eq!(Share::ALL.hundredths(), 10_000);
        assert_eq!(share(3712).to_string(), "37.12");
        assert_eq!(share(5).to_string(), "0.05");
        assert_eq!(Share::default().to_string(), "0.00");
    }

    /// Verifies: REQ-OBSERVE-384, REQ-OBSERVE-383. Technique: partition,
    /// fault-injection. Oracle: specification (the machine's files under
    /// `/proc/pressure`; a kernel without them; a file not of the form).
    #[test]
    fn the_machine_s_pressure_is_read_from_its_file_and_its_absence_said() {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join("proc/pressure");
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("memory"), SQUEEZED).expect("laid");
        std::fs::write(at.join("io"), "some avg10=x\n").expect("laid");
        let memory = machine(root.path(), Resource::Memory).expect("read");
        assert_eq!(memory.some.map(|some| some.avg10), Some(share(3712)));
        assert!(machine(root.path(), Resource::Processor).is_err_and(|error| error.is_gone()));
        let malformed = machine(root.path(), Resource::Io).expect_err("refused");
        assert!(
            matches!(malformed, Error::Malformed { .. }),
            "{malformed:?}"
        );
        assert_eq!(
            Resource::ALL.map(Resource::word),
            ["cpu", "memory", "io", "irq"]
        );
    }

    /// Verifies: REQ-OBSERVE-384. Technique: boundary. Oracle: specification
    /// (psi.rst: a threshold of a microsecond or more, at most its window;
    /// an unprivileged window a multiple of two seconds up to ten).
    #[test]
    fn a_threshold_is_a_microsecond_or_more_and_at_most_its_window() {
        assert_eq!(Threshold::new(Duration::ZERO, Window::Two), None);
        assert_eq!(Threshold::new(Duration::from_nanos(999), Window::Two), None);
        assert_eq!(
            Threshold::new(Duration::from_millis(2001), Window::Two),
            None
        );
        let full = Threshold::new(Duration::from_secs(2), Window::Two).expect("a threshold");
        assert_eq!(
            (full.stall(), full.window()),
            (Duration::from_secs(2), Window::Two)
        );
        let least = Threshold::new(Duration::from_nanos(1_999), Window::Ten).expect("a threshold");
        assert_eq!(least.stall(), Duration::from_micros(1));
        assert_eq!(
            [
                Window::Two,
                Window::Four,
                Window::Six,
                Window::Eight,
                Window::Ten
            ]
            .map(|window| window.length().as_secs()),
            [2, 4, 6, 8, 10]
        );
    }

    /// The line a trigger writes, armed on a stand-in file that says the
    /// pressure first: what it wrote, to its closing NUL.
    fn armed(watched: Watched, threshold: Threshold) -> Vec<u8> {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join("proc/pressure");
        std::fs::create_dir_all(&at).expect("made");
        let (resource, _) = watched.names();
        std::fs::write(at.join(resource.word()), SQUEEZED).expect("laid");
        let trigger = Trigger::arm(root.path(), watched, threshold).expect("armed");
        assert_eq!(
            (trigger.watched(), trigger.threshold()),
            (watched, threshold)
        );
        drop(trigger);
        let mut written = std::fs::read(at.join(resource.word())).expect("read back");
        let end = written.iter().position(|byte| *byte == 0).expect("its NUL");
        written.truncate(end + 1);
        written
    }

    /// Verifies: REQ-OBSERVE-384. Technique: partition. Oracle:
    /// specification (psi.rst, "Userspace monitor usage": `<some|full>
    /// <stall us> <window us>`, the string's closing NUL written with it).
    #[test]
    fn a_trigger_writes_its_line_its_stall_and_its_window_in_microseconds() {
        let threshold =
            Threshold::new(Duration::from_millis(150), Window::Two).expect("a threshold");
        assert_eq!(
            armed(Watched::MemorySome, threshold),
            b"some 150000 2000000\0"
        );
        let ten = Threshold::new(Duration::from_secs(1), Window::Ten).expect("a threshold");
        assert_eq!(armed(Watched::IoFull, ten), b"full 1000000 10000000\0");
        assert_eq!(
            [
                Watched::ProcessorSome,
                Watched::ProcessorFull,
                Watched::MemorySome,
                Watched::MemoryFull,
                Watched::IoSome,
                Watched::IoFull,
                Watched::InterruptsFull,
            ]
            .map(|watched| {
                let (resource, line) = watched.names();
                format!("{} {line}", resource.word())
            }),
            [
                "cpu some",
                "cpu full",
                "memory some",
                "memory full",
                "io some",
                "io full",
                "irq full"
            ]
        );
    }

    /// Verifies: REQ-OBSERVE-384. Technique: fault-injection. Oracle:
    /// specification (a kernel without pressure has no file to arm; one
    /// that cannot be opened to be written is said; nothing is read before
    /// the line is written).
    #[test]
    fn a_trigger_without_its_file_is_refused_and_said() {
        let threshold =
            Threshold::new(Duration::from_millis(100), Window::Two).expect("a threshold");
        let refused = Trigger::arm(Path::new("/nonexistent-root"), Watched::IoSome, threshold)
            .expect_err("no file");
        assert!(refused.is_gone(), "{refused:?}");
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join("proc/pressure");
        std::fs::create_dir_all(at.join("io")).expect("made");
        let directory =
            Trigger::arm(root.path(), Watched::IoSome, threshold).expect_err("a directory");
        assert!(matches!(directory, Error::File { .. }), "{directory:?}");
        // Nothing read first: an empty file is armed on.
        std::fs::write(at.join("irq"), "").expect("laid");
        assert!(Trigger::arm(root.path(), Watched::InterruptsFull, threshold).is_ok());
    }

    /// Verifies: REQ-OBSERVE-384. Technique: state-transition, boundary.
    /// Oracle: specification (kernel/sched/psi.c of Linux 6.12.122,
    /// `psi_trigger_create`, `window_update`, `update_triggers`: at most four
    /// wake-ups after the arming can hold the stall before it, so the first
    /// four are not judged and every later one is, whatever the window; a
    /// trigger armed anew starts again; nothing is read).
    #[test]
    fn its_first_four_wake_ups_are_not_judged_and_every_later_one_is() {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join("proc/pressure");
        std::fs::create_dir_all(&at).expect("made");
        let file = at.join("memory");
        std::fs::write(&file, SQUEEZED).expect("laid");
        for window in [
            Window::Two,
            Window::Four,
            Window::Six,
            Window::Eight,
            Window::Ten,
        ] {
            let threshold =
                Threshold::new(Duration::from_millis(150), window).expect("a threshold");
            let trigger = Trigger::arm(root.path(), Watched::MemorySome, threshold).expect("armed");
            let heard: Vec<bool> = (0..6).map(|_| trigger.judged()).collect();
            assert_eq!(
                heard,
                [false, false, false, false, true, true],
                "{window:?}"
            );
        }
        assert_eq!(super::UNJUDGED, 4);
        // Its file gone: nothing is read, so nothing fails.
        let threshold =
            Threshold::new(Duration::from_millis(150), Window::Two).expect("a threshold");
        let trigger = Trigger::arm(root.path(), Watched::MemorySome, threshold).expect("armed");
        std::fs::remove_file(&file).expect("removed");
        assert_eq!(
            (0..5).map(|_| trigger.judged()).collect::<Vec<_>>(),
            [false, false, false, false, true]
        );
    }

    /// Verifies: REQ-OBSERVE-384. Technique: partition. Oracle:
    /// specification (the trigger is waited on for the exceptional alone:
    /// its descriptor the source's).
    #[test]
    fn a_trigger_as_a_source_holds_its_descriptor() {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join("proc/pressure");
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("io"), SQUEEZED).expect("laid");
        let threshold =
            Threshold::new(Duration::from_millis(100), Window::Four).expect("a threshold");
        let source = Trigger::into_source(std::rc::Rc::new(
            Trigger::arm(root.path(), Watched::IoSome, threshold).expect("armed"),
        ));
        assert_eq!(source.get_ref().watched(), Watched::IoSome);
        assert!(
            std::os::fd::AsFd::as_fd(source.get_ref())
                .try_clone_to_owned()
                .is_ok()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-384, REQ-OBSERVE-383. Technique: property.
        /// Oracle: specification (any figures the kernel could write are
        /// read as written).
        #[test]
        fn any_pressure_the_kernel_could_write_is_read_as_written(
            shares in proptest::collection::vec(0..=10_000_u16, 6),
            totals in any::<[u64; 2]>(),
            with_some in any::<bool>(),
        ) {
            let line = |kind: &str, at: usize, total: u64| {
                format!(
                    "{kind} avg10={} avg60={} avg300={} total={total}\n",
                    share(shares[at]), share(shares[at + 1]), share(shares[at + 2])
                )
            };
            let mut text = String::new();
            if with_some {
                text.push_str(&line("some", 0, totals[0]));
            }
            text.push_str(&line("full", 3, totals[1]));
            let read = read(&text).expect("the kernel's form");
            prop_assert_eq!(
                read.some.map(|some| (some.avg10.hundredths(), some.avg300.hundredths(), some.total)),
                with_some.then(|| (shares[0], shares[2], Duration::from_micros(totals[0])))
            );
            prop_assert_eq!(
                read.full.map(|full| (full.avg60.hundredths(), full.total)),
                Some((shares[4], Duration::from_micros(totals[1])))
            );
        }
    }
}
