// SPDX-License-Identifier: Apache-2.0

//! How much of the time work waited for a resource -- the processor,
//! memory, I/O, interrupts -- as the kernel's pressure stall information
//! says it (PSI, the kernel's `Documentation/accounting/psi.rst`): the
//! machine's in `/proc/pressure/{cpu,memory,io,irq}` ([`machine`]), a
//! control group's in its `cpu.pressure`, `memory.pressure` and
//! `io.pressure` ([`crate::cgroups::pressure`]), both taken by
//! atomos-syscall-process's `control_group::pressure`, the one reader of a
//! pressure file's text (the coordinator's ruling of 2026-12-29), which
//! gives each line's shares beside its total ([`Pressure`]); and a
//! [`Trigger`] that the kernel wakes when a stall reaches its threshold
//! within its window, which atomos's event loop waits on
//! ([`Trigger::into_source`]), so that nothing reads pressure at rest
//! (roadmap M7.93; M7.80's form). The realtime grant's canary
//! (decision 0253 §7, M22.405) is to arm this same [`Trigger`] on
//! `/proc/pressure/cpu` and keep no reader of its own: one watcher of
//! pressure, not two.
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
//! **A privileged trigger is judged from its first wake-up.** The kernel
//! makes a trigger privileged by its file's opener, not by its writer
//! ([`Opener`]): one opened by a holder of `CAP_SYS_RESOURCE` is summed by
//! the kernel's polling, whose windows start from the totals it has just
//! summed, and wakes for its stall alone. A file handed by such an opener
//! is armed so ([`Trigger::arm_handed`]). [`Trigger::arm`] opens the file
//! itself and judges as unprivileged: a caller of it that holds
//! `CAP_SYS_RESOURCE` gets a privileged trigger whose first four wake-ups,
//! its stall's, are not judged.
//!
//! What a reading costs is measurement 0464's: the kernel sums its state
//! of every processor at each read, 14 to 17 us a file on a build VM of 64
//! processors (`irq`'s one line 3 to 4 us), so some 2 us on a machine of
//! eight.
//!
//! [`Stalls`]: atomos_syscall_process::control_group::pressure::Stalls

use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use atomos_error::said;
use atomos_syscall_process::control_group::pressure::{self, Pressure, Resource};

use crate::kernel_file::{self, Error, Unlike};

/// The most a pressure file says: two lines of the kernel's form.
const BOUND: usize = 256;

/// `text` read by the one reader of a pressure file, its refusal said as
/// the readers of waiting say theirs: the machine's and a group's
/// pressure alike ([`machine`], [`crate::cgroups::pressure`]).
pub(crate) fn read(text: &str) -> Result<Pressure, Unlike> {
    pressure::read(text).map_err(|refused| Unlike::from(said(&refused)))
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
/// without its accounting), [`Error::Malformed`] where the one reader of a
/// pressure file refuses it.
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
            Self::IoSome => (Resource::Disk, "some"),
            Self::IoFull => (Resource::Disk, "full"),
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
    /// The wake-ups after its arming it does not judge: [`UNJUDGED`] where
    /// its file's opener was unprivileged, none where privileged
    /// ([`Opener`]).
    unjudged: u8,
    /// The wake-ups asked of it so far, up to `unjudged`.
    heard: Cell<u8>,
}

/// The wake-ups after its arming a trigger does not judge: the most the
/// kernel's stale start of its window can make (the module's "Its first
/// wake-ups are not judged").
pub const UNJUDGED: u8 = 4;

/// Who opened a pressure file handed to be armed on ([`Trigger::arm_handed`]),
/// which makes the kind of the trigger written into it: the kernel judges
/// a trigger by its file's opener -- `file->f_cred`, whether it held
/// `CAP_SYS_RESOURCE` when it opened the file (`psi_trigger_create`, read
/// in kernel/sched/psi.c of Debian's 6.12.122 source), "so that a
/// privileged user could open the file and delegate the write to an
/// unprivileged one", as the kernel's comment there says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opener {
    /// One that held `CAP_SYS_RESOURCE`: the system's service manager,
    /// which opens a unit's `OpenFile=` before the unit's credentials are
    /// taken. Its trigger is summed by the kernel's own polling
    /// (`PSI_POLL`), whose windows start anew from the totals just summed
    /// each time the polling begins (`init_rtpoll_triggers`), so it is
    /// never woken by the stall before its arming, and every wake-up of it
    /// is judged. Measured on a build VM on 2026-12-30 (Linux 6.12.122,
    /// 40 s, `some 140000 2000000` and `full 200000 2000000` beside the
    /// same unprivileged): the privileged triggers woke at 22.3, 24.4 and
    /// 39.2 s and not at all, where the unprivileged woke at 1.5 and 3.5 s
    /// each with no stall and, for `some`, at 21.6 and 39.6 s with the
    /// privileged one. The price: a kernel thread of real-time priority
    /// (`psimon`), which wakes each tenth of the shortest window while the
    /// state watched changes, and sleeps while it does not.
    Privileged,
    /// One without it: the first [`UNJUDGED`] wake-ups of its trigger are
    /// not judged (the module's "Its first wake-ups are not judged").
    Unprivileged,
}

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
        let (resource, _) = watched.names();
        let path = machine_path(root, resource);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| Error::of(&path, source))?;
        Self::written(file, &path, watched, threshold, UNJUDGED)
    }

    /// A trigger on the machine's `watched` line written into `file`: the
    /// machine's `/proc/pressure/<resource>` opened to be read and written
    /// by another, `opener` -- a service manager that hands it, opened
    /// before the unit's own `/proc` showed only its processes (systemd's
    /// `OpenFile=`) --, one trigger a file, as the kernel takes one an
    /// open file. Its first [`UNJUDGED`] wake-ups are not judged where
    /// `opener` was unprivileged, and every one is where it was privileged
    /// ([`Opener`]). What goes wrong names the machine's file.
    ///
    /// # Errors
    ///
    /// What writing the line met ([`Error::of`]), as for [`Trigger::arm`];
    /// [`Error::File`] with `EBADF` where `file` was not opened to be
    /// written.
    pub fn arm_handed(
        file: File,
        opener: Opener,
        watched: Watched,
        threshold: Threshold,
    ) -> Result<Self, Error> {
        let (resource, _) = watched.names();
        let unjudged = match opener {
            Opener::Privileged => 0,
            Opener::Unprivileged => UNJUDGED,
        };
        Self::written(
            file,
            &machine_path(Path::new("/"), resource),
            watched,
            threshold,
            unjudged,
        )
    }

    /// The trigger of `watched` at `threshold` written into `file`, the
    /// pressure file at `path`: the line `<some|full> <stall us> <window
    /// us>` with its closing NUL (the kernel takes the last byte written
    /// for its end); its first `unjudged` wake-ups not judged.
    fn written(
        mut file: File,
        path: &Path,
        watched: Watched,
        threshold: Threshold,
        unjudged: u8,
    ) -> Result<Self, Error> {
        let (_, line) = watched.names();
        let window = threshold.window.length().as_micros();
        let written = format!("{line} {} {window}\0", threshold.stall);
        file.write_all(written.as_bytes())
            .map_err(|source| Error::of(path, source))?;
        Ok(Self {
            file,
            watched,
            threshold,
            unjudged,
            heard: Cell::new(0),
        })
    }

    /// Whether a wake-up of it, asked once each, is judged: none of the
    /// first [`UNJUDGED`] after its arming where the kernel may make them
    /// of the stall before it -- a file its arming opened, or one an
    /// unprivileged opener handed (the module's "Its first wake-ups are
    /// not judged") --, every one where a privileged opener handed it
    /// ([`Opener::Privileged`]); every later one, the kernel's for its
    /// stall reached. Nothing is read.
    #[must_use]
    pub fn judged(&self) -> bool {
        let heard = self.heard.get();
        if heard >= self.unjudged {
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
    /// [`Readiness`](atomos_event_loop::Readiness) it has no use for --
    /// there is nothing to read -- and failing with `E`, and never woken at
    /// rest. Its holder keeps another handle of the same trigger and asks
    /// it in the callback whether the wake-up is [`Trigger::judged`].
    #[must_use]
    pub const fn into_source<E>(trigger: Rc<Self>) -> atomos_event_loop::Generic<Rc<Self>, E> {
        atomos_event_loop::Generic::priority(trigger)
    }
}

impl AsFd for Trigger {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

#[cfg(test)]
mod tests {
    //! The machine's files read, and the trigger held to the line the
    //! kernel takes, on a stand-in file; the kernel's own trigger is the
    //! QEMU test's (`a_pressure_trigger_fires_under_a_squeeze_and_never_at_rest`).
    //! The text of a pressure file is its one reader's, held to the
    //! kernel's form where it is defined (atomos-syscall-process's
    //! `control_group::pressure`).

    use std::fs::{File, OpenOptions};
    use std::path::Path;
    use std::time::Duration;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::control_group::pressure::{Resource, Share};

    use super::{Opener, Threshold, Trigger, Watched, Window, machine};
    use crate::kernel_file::Error;

    /// `/proc/pressure/memory` of a squeezed machine, as Linux 6.12 wrote it.
    const SQUEEZED: &str = "some avg10=37.12 avg60=9.80 avg300=2.07 total=48213397\n\
                            full avg10=21.40 avg60=5.31 avg300=1.11 total=27006150\n";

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
        std::fs::write(
            at.join("irq"),
            "full avg10=0.25 avg60=0.10 avg300=0.02 total=81\n",
        )
        .expect("laid");
        let memory = machine(root.path(), Resource::Memory).expect("read");
        assert_eq!(
            memory.some.map(|some| some.avg10),
            Share::of_hundredths(3712)
        );
        // The interrupts': its full line alone.
        let interrupts = machine(root.path(), Resource::Interrupts).expect("read");
        assert_eq!(
            (
                interrupts.some,
                interrupts.full.map(|full| full.avg10.hundredths())
            ),
            (None, Some(25))
        );
        assert!(machine(root.path(), Resource::Processor).is_err_and(|error| error.is_gone()));
        let malformed = machine(root.path(), Resource::Disk).expect_err("refused");
        assert!(
            matches!(
                &malformed,
                Error::Malformed { path, .. } if path == &at.join("io")
            ),
            "{malformed:?}"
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
        let source = Trigger::into_source::<std::io::Error>(std::rc::Rc::new(
            Trigger::arm(root.path(), Watched::IoSome, threshold).expect("armed"),
        ));
        assert_eq!(source.get_ref().watched(), Watched::IoSome);
        assert!(
            std::os::fd::AsFd::as_fd(source.get_ref())
                .try_clone_to_owned()
                .is_ok()
        );
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- a file handed open to
    /// be written, and one handed to be read alone. Oracle: specification
    /// (psi.rst: the trigger's line written into the pressure file; a
    /// descriptor not opened to be written takes no write, `EBADF`), and
    /// systemd's `OpenFile=`, which opens the file to be read and written.
    #[test]
    fn a_handed_file_takes_the_trigger_and_one_opened_to_be_read_is_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let file = root.path().join("memory");
        std::fs::write(&file, SQUEEZED).expect("laid");
        let threshold =
            Threshold::new(Duration::from_millis(150), Window::Two).expect("a threshold");
        let handed = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&file)
            .expect("opened");
        let trigger =
            Trigger::arm_handed(handed, Opener::Unprivileged, Watched::MemorySome, threshold)
                .expect("armed");
        assert_eq!(trigger.watched(), Watched::MemorySome);
        drop(trigger);
        assert!(
            std::fs::read(&file)
                .expect("read back")
                .starts_with(b"some 150000 2000000\0")
        );
        let read_alone = File::open(&file).expect("opened");
        match Trigger::arm_handed(
            read_alone,
            Opener::Privileged,
            Watched::MemoryFull,
            threshold,
        ) {
            Err(Error::File { path, source }) => {
                assert_eq!(path, Path::new("/proc/pressure/memory"));
                assert_eq!(Errno::from_io_error(&source), Some(Errno::BADF), "{source}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- each opener of a
    /// handed file. Oracle: specification (kernel/sched/psi.c of Linux
    /// 6.12.122: `psi_trigger_create` judges a trigger privileged by
    /// `file->f_cred`; a privileged trigger's window starts from the
    /// polling's fresh totals, `init_rtpoll_triggers`, so its every wake-up
    /// is its stall's; an unprivileged one's first four may not be).
    #[test]
    fn a_trigger_handed_by_a_privileged_opener_judges_its_first_wake_up() {
        let root = tempfile::tempdir().expect("a directory");
        let file = root.path().join("memory");
        std::fs::write(&file, SQUEEZED).expect("laid");
        let threshold =
            Threshold::new(Duration::from_millis(100), Window::Two).expect("a threshold");
        let heard = |opener| {
            let handed = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&file)
                .expect("opened");
            let trigger =
                Trigger::arm_handed(handed, opener, Watched::MemoryFull, threshold).expect("armed");
            (0..6).map(|_| trigger.judged()).collect::<Vec<_>>()
        };
        assert_eq!(heard(Opener::Privileged), [true; 6]);
        assert_eq!(
            heard(Opener::Unprivileged),
            [false, false, false, false, true, true]
        );
    }
}
