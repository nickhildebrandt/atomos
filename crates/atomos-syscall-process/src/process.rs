// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/process/syscalls.rs`,
//! `src/backend/libc/process/wait.rs`, `src/pid.rs`, `src/process/kill.rs`,
//! `src/process/prctl.rs`, `src/process/umask.rs`, `src/process/wait.rs`,
//! `src/signal.rs`; the signals noted, `wait4`, `close_range` and
//! `kill_every_process` are atomos's own.
//!
//! A process's own: its ID, the signals it sends and notes, the children
//! and the process groups it ends and waits for, the orphans it takes in,
//! the parent whose end it hears, and its mask of permissions.

use std::num::NonZeroI32;

use bitflags::bitflags;

use crate::{Errno, raw};

/// A process's ID: never nought.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(NonZeroI32);

impl Pid {
    /// The ID of `raw`, where it is one: positive.
    #[must_use]
    pub fn from_raw(raw: i32) -> Option<Self> {
        NonZeroI32::new(raw).filter(|raw| raw.get() > 0).map(Self)
    }

    /// The ID of a child the standard library started, as its `id()`
    /// says it; `None` for a number no process has (above `i32::MAX`), which
    /// as a `Pid` would name a process group, or every process.
    #[must_use]
    pub fn from_child(id: u32) -> Option<Self> {
        Self::from_raw(i32::try_from(id).ok()?)
    }

    /// The ID itself.
    #[must_use]
    pub const fn as_raw_nonzero(self) -> NonZeroI32 {
        self.0
    }
}

/// A signal, as signal(7) numbers it: one of the standard signals and the
/// real-time ones, 1 to 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signal(i32);

impl Signal {
    /// `SIGKILL`: ended at once.
    pub const KILL: Self = Self(libc::SIGKILL);
    /// `SIGTERM`: asked to end.
    pub const TERM: Self = Self(libc::SIGTERM);
    /// `SIGSTOP`: stopped where it is, until `SIGCONT`; it cannot be
    /// caught.
    pub const STOP: Self = Self(libc::SIGSTOP);
    /// `SIGCONT`: a stopped process continued.
    pub const CONT: Self = Self(libc::SIGCONT);
    /// `SIGINT`: interrupted from the terminal, `Ctrl-C`.
    pub const INT: Self = Self(libc::SIGINT);
    /// `SIGHUP`: the terminal, or the connection it came over, is gone.
    pub const HUP: Self = Self(libc::SIGHUP);
    /// `SIGQUIT`: quit from the terminal, `Ctrl-\`.
    pub const QUIT: Self = Self(libc::SIGQUIT);
    /// `SIGTSTP`: stopped from the terminal, `Ctrl-Z`.
    pub const TSTP: Self = Self(libc::SIGTSTP);
    /// `SIGSYS`: a system call a seccomp filter refuses, which ends the
    /// process.
    pub const SYS: Self = Self(libc::SIGSYS);
    /// `SIGABRT`: the process aborted itself, as a failed check or a panic
    /// of a program built to abort ends it.
    pub const ABRT: Self = Self(libc::SIGABRT);
    /// `SIGXFSZ`: a file written beyond the process's limit of a file's
    /// size, which ends the process.
    pub const XFSZ: Self = Self(libc::SIGXFSZ);
    /// `SIGUSR1`: the first signal left to the program to give a meaning.
    pub const USR1: Self = Self(libc::SIGUSR1);
    /// `SIGUSR2`: the second signal left to the program to give a meaning.
    pub const USR2: Self = Self(libc::SIGUSR2);
    /// `SIGTTIN`: a read from the terminal by a process of a background
    /// group, which stops it.
    pub const TTIN: Self = Self(libc::SIGTTIN);
    /// `SIGTTOU`: a write to the terminal, or a change of its settings, by
    /// a process of a background group, which stops it.
    pub const TTOU: Self = Self(libc::SIGTTOU);

    /// `SIGRTMIN+offset`: a real-time signal, counted from the first the C
    /// library leaves to programs, as `systemd(1)` names the ones it takes
    /// -- `SIGRTMIN+22` sets its log level to debug, `SIGRTMIN+23` restores
    /// it.
    #[must_use]
    pub fn realtime(offset: i32) -> Self {
        Self(libc::SIGRTMIN() + offset)
    }

    /// Every real-time signal the C library leaves to programs,
    /// `SIGRTMIN` to `SIGRTMAX`.
    #[must_use]
    pub fn every_realtime() -> Vec<Self> {
        (libc::SIGRTMIN()..=libc::SIGRTMAX()).map(Self).collect()
    }

    /// The signal of a number the kernel said.
    #[must_use]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// The number itself.
    #[must_use]
    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

impl std::fmt::Display for Signal {
    /// Its name, as signal(7) writes it, for the signals named here; `signal
    /// <n>` for the rest.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match *self {
            Self::INT => "SIGINT",
            Self::HUP => "SIGHUP",
            Self::QUIT => "SIGQUIT",
            Self::TSTP => "SIGTSTP",
            Self::KILL => "SIGKILL",
            Self::TERM => "SIGTERM",
            Self::STOP => "SIGSTOP",
            Self::CONT => "SIGCONT",
            Self::SYS => "SIGSYS",
            Self::XFSZ => "SIGXFSZ",
            Self::USR1 => "SIGUSR1",
            Self::USR2 => "SIGUSR2",
            Self::TTIN => "SIGTTIN",
            Self::TTOU => "SIGTTOU",
            Self(number) => return write!(formatter, "signal {number}"),
        };
        formatter.write_str(name)
    }
}

/// Which child [`waitid`] waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitId {
    /// `P_PID`: the one with this ID.
    Pid(Pid),
    /// `P_ALL`: any of them.
    All,
}

bitflags! {
    /// `W*`: what [`waitid`] waits for, and what it leaves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct WaitIdOptions: u32 {
        /// `WEXITED`: a child that ended.
        const EXITED = libc::WEXITED as u32;
        /// `WSTOPPED`: a child a signal stopped, told once, unless
        /// [`Self::NOWAIT`] leaves it for the next wait, for as long as it
        /// stays stopped.
        const STOPPED = libc::WSTOPPED as u32;
        /// `WCONTINUED`: a stopped child that `SIGCONT` continued, told
        /// once, unless [`Self::NOWAIT`] leaves it for the next wait.
        const CONTINUED = libc::WCONTINUED as u32;
        /// `WNOWAIT`: left to be waited for again; the child stays a zombie
        /// until it is.
        const NOWAIT = libc::WNOWAIT as u32;
        /// `WNOHANG`: answered at once, with no child where none has ended
        /// yet.
        const NOHANG = libc::WNOHANG as u32;
    }
}

/// `kill(2)`: `signal` sent to a process.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process,
/// [`Errno::PERM`] for one this process may not signal.
pub fn kill_process(pid: Pid, signal: Signal) -> Result<(), Errno> {
    raw::process::kill(pid.0.get(), signal.0)
}

/// `kill(2)` with a negated ID: `signal` sent to every process of a group.
///
/// # Errors
///
/// What the kernel answered.
pub fn kill_process_group(group: Pid, signal: Signal) -> Result<(), Errno> {
    raw::process::kill(-group.0.get(), signal.0)
}

/// `kill(2)` of -1: `signal` sent to every process this one may signal but
/// itself -- in a PID namespace whose first process asks, every other
/// process of the namespace. The kernel sends it to all of them under the
/// lock a `fork` takes, and a `fork` with a fatal signal pending fails: no
/// process a signalled one was starting escapes it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] where there was no process to
/// signal.
pub fn kill_every_process(signal: Signal) -> Result<(), Errno> {
    raw::process::kill(-1, signal.0)
}

/// `pidfd_open(2)`: a descriptor of a process, which names it for as long
/// as it is open, whatever reuses its ID, and turns readable once it has
/// ended -- reaped or not; `flags` are the call's `PIDFD_*` bits: the one
/// wrapper of the call, the runner's ([`crate::supervision`]) and beneath
/// atomos-syscall's `process::pidfd_open`, its typed front.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process,
/// [`Errno::INVAL`] for a flag it does not know.
pub fn pidfd_open(pid: Pid, flags: u32) -> Result<std::os::fd::OwnedFd, Errno> {
    raw::process::pidfd_open(pid.0.get(), flags)
}

/// `signals` noted rather than ending the process (`sigaction(2)`): each
/// caught by a handler that keeps its number for [`noted_signal`], the
/// calls it interrupts restarted, and that makes a descriptor readable,
/// once, so that the runner's wait for a program ([`crate::supervision`])
/// hears it as an event. A program started after starts with every
/// signal's default: the kernel resets a caught signal across `execve(2)`
/// -- where a blocked one stays blocked, which the standard library passes
/// on to every child it starts, and which no child that waits for `SIGTERM`
/// to end it would ever see.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a number that is no
/// signal, or one no handler can catch, the signals before it noted; and
/// what it answered the pipe the handler tells of a signal on -- then none
/// is noted, so that no wait for a program misses a signal it would end
/// on ([`Errno::MFILE`] where the process has no descriptor left).
pub fn note_signals(signals: &[Signal]) -> Result<(), Errno> {
    noted_pipe_laid()?;
    signals
        .iter()
        .try_for_each(|signal| raw::process::note_signal(signal.0))
}

/// The descriptor that turns readable once [`note_signals`]' handler has
/// taken a signal, and stays so for the rest of the process's life: the
/// reading end of a pipe the handler writes one byte to on the first, made
/// as the first signals are noted, so that a wait for a program's end that
/// polls it beside the program's ([`crate::supervision`]) ends on a noted
/// signal whichever thread the kernel handed it to. `None` before any
/// signal is noted: none can be taken then.
#[must_use]
pub(crate) fn noted_signals() -> Option<std::os::fd::BorrowedFd<'static>> {
    use std::os::fd::AsFd as _;
    NOTED_PIPE.get().map(|(reading, _)| reading.as_fd())
}

/// The pipe [`noted_signals`] reads, made once as signals are first noted:
/// its reading and its writing end, kept for the rest of the process's
/// life.
static NOTED_PIPE: std::sync::OnceLock<(std::io::PipeReader, std::io::PipeWriter)> =
    std::sync::OnceLock::new();

/// The pipe of [`noted_signals`], made and handed to the handler where it
/// is not yet: once, whoever notes signals first.
///
/// # Errors
///
/// What the kernel answered the pipe with, where it could not be made.
fn noted_pipe_laid() -> Result<(), Errno> {
    use std::os::fd::AsFd as _;
    if NOTED_PIPE.get().is_none() {
        let made = std::io::pipe()
            .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::MFILE))?;
        // Another thread's pipe, laid first, is kept, and this one closed.
        let _ = NOTED_PIPE.set(made);
    }
    if let Some((_, writing)) = NOTED_PIPE.get() {
        raw::process::tell_noted_to(writing.as_fd());
    }
    Ok(())
}

/// The signal [`note_signals`]' handler last took, if one has been.
#[must_use]
pub fn noted_signal() -> Option<Signal> {
    match raw::process::NOTED.load(std::sync::atomic::Ordering::SeqCst) {
        0 => None,
        signal => Some(Signal(signal)),
    }
}

/// How many signals [`note_signals`]' handler has taken: a signal that
/// comes again, the same as the one before, counted again.
#[must_use]
pub fn times_noted() -> u64 {
    raw::process::TIMES_NOTED.load(std::sync::atomic::Ordering::SeqCst)
}

/// What a signal does when it comes, as [`signal_disposition`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Disposition {
    /// `SIG_DFL`: its default.
    Default,
    /// `SIG_IGN`: nothing.
    Ignored,
    /// A handler of the process's catches it -- [`note_signals`]', or a
    /// library's; reset to the default across `execve(2)`.
    Caught,
}

/// `sigaction(2)` asked alone: what `signal` does when it comes -- a
/// signal ignored when the program started among them, which a shell keeps
/// ignored.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a number that is no
/// signal.
pub fn signal_disposition(signal: Signal) -> Result<Disposition, Errno> {
    raw::process::signal_action(signal.0).map(disposition)
}

/// The disposition of a handler `sigaction` said.
const fn disposition(handler: libc::sighandler_t) -> Disposition {
    match handler {
        libc::SIG_DFL => Disposition::Default,
        libc::SIG_IGN => Disposition::Ignored,
        _ => Disposition::Caught,
    }
}

/// `waitid(2)`: the child `child` names once it is in the state `options`
/// names -- by its ID, or `None` where [`WaitIdOptions::NOHANG`] found
/// none in it yet.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first,
/// [`Errno::CHILD`] where there is no such child.
pub fn waitid(child: WaitId, options: WaitIdOptions) -> Result<Option<Pid>, Errno> {
    let (kind, id) = match child {
        WaitId::Pid(pid) => (libc::P_PID, pid.0.get().cast_unsigned()),
        WaitId::All => (libc::P_ALL, 0),
    };
    raw::process::waitid(kind, id, options.bits().cast_signed())
        .map(|ended| ended.and_then(Pid::from_raw))
}

/// What processes spent of the processor, in user mode and in the kernel
/// on their behalf -- the scheduler's count of the time their threads ran,
/// split between the two by the kernel's sampling, never the clock's,
/// which counts every wait for a processor too (CONTRIBUTING §5d rule 45).
/// Read two ways: as the kernel accounts it to a parent when the parent
/// reaps a child ([`wait4`]) -- the child's own and that of every
/// descendant it waited for, but not what one left behind spends after its
/// parent ended, which is another's to reap -- and as it accounts it to a
/// control group ([`crate::control_group::cpu_stat`]) -- every process's
/// in the group and beneath it, for as long as each was there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcessorTime {
    /// In user mode (`ru_utime`; a group's `user_usec`).
    pub user: std::time::Duration,
    /// In the kernel, on its behalf (`ru_stime`; a group's `system_usec`).
    pub system: std::time::Duration,
}

impl ProcessorTime {
    /// Both together.
    #[must_use]
    pub fn total(self) -> std::time::Duration {
        self.user.saturating_add(self.system)
    }
}

/// A child [`wait4`] reaped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reaped {
    /// How it ended, as the kernel encodes a wait status: what
    /// `std::os::unix::process::ExitStatusExt::from_raw` reads.
    pub status: i32,
    /// What it spent of the processor.
    pub processor: ProcessorTime,
}

/// `wait4(2)`: the child `pid` waited for to its end and reaped -- at once
/// where it has ended already -- how it ended, and what it and every
/// descendant it waited for spent of the processor.
///
/// # Errors
///
/// What the kernel answered: [`Errno::CHILD`] where `pid` is no child of
/// this process, or one already reaped; [`Errno::INTR`] where a signal
/// whose handler does not restart the call came first.
pub fn wait4(pid: Pid) -> Result<Reaped, Errno> {
    let (status, usage) = raw::process::wait4(pid.0.get())?;
    let duration = |time: libc::timeval| {
        std::time::Duration::from_secs(u64::try_from(time.tv_sec).unwrap_or(0))
            + std::time::Duration::from_micros(u64::try_from(time.tv_usec).unwrap_or(0))
    };
    Ok(Reaped {
        status,
        processor: ProcessorTime {
            user: duration(usage.ru_utime),
            system: duration(usage.ru_stime),
        },
    })
}

/// `umask(2)`: the mask of the permissions new files are made without, as
/// a file's mode bits, set; the one before. atomos-syscall's `umask` is
/// this call, its mode typed as that crate types modes.
#[must_use = "the mask before is what a caller puts back"]
pub fn umask(mask: u32) -> u32 {
    raw::process::umask(mask)
}

/// `prctl(PR_SET_CHILD_SUBREAPER)`: this process made the reaper of the
/// orphans among its descendants -- a process whose parent ends is handed
/// to it, rather than to the init of its namespace, and it alone can end
/// and reap what its children left behind.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_child_subreaper() -> Result<(), Errno> {
    raw::process::set_child_subreaper(true)
}

/// `close_range(2)` with `CLOSE_RANGE_CLOEXEC`: every descriptor of this
/// process from `first` on -- those its starter left open across its own
/// `execve` among them -- closed at the next `execve(2)` of any process
/// started from here on, and left open in this one.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOSYS`] on a kernel before 5.11.
pub fn close_on_exec_from(first: u32) -> Result<(), Errno> {
    raw::process::close_range_on_exec(first)
}

/// `prctl(PR_SET_PDEATHSIG)`: `signal` sent to this process when the
/// thread that started it ends -- the thread, not its process: a process
/// started from a thread that ends before it is sent the signal then --
/// or none. Kept across `execve` but for a program that raises its
/// privileges; a child of this process's does not inherit it.
///
/// # Errors
///
/// [`Errno::INVAL`] for a number no signal has.
pub fn set_parent_process_death_signal(signal: Option<Signal>) -> Result<(), Errno> {
    raw::process::set_parent_death_signal(signal.map_or(0, Signal::as_raw))
}

/// `prctl(PR_GET_PDEATHSIG)`: the signal the end of the thread that started
/// this process sends it, if any.
///
/// # Errors
///
/// What the kernel answered, which for this question is nothing it is known
/// to answer.
pub fn parent_process_death_signal() -> Result<Option<Signal>, Errno> {
    raw::process::parent_death_signal().map(|number| (number != 0).then_some(Signal(number)))
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

    use atomos_testkit::timeout::Timeout;

    use super::{Pid, Signal, WaitId, WaitIdOptions};
    use crate::Errno;

    #[test]
    fn an_id_is_positive_and_a_child_s_is_its_own() {
        assert_eq!(Pid::from_raw(0), None);
        assert_eq!(Pid::from_raw(-4), None);
        assert_eq!(Pid::from_child(u32::MAX), None);
        assert_eq!(
            Pid::from_raw(42).map(|pid| pid.as_raw_nonzero().get()),
            Some(42)
        );
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        assert_eq!(pid.as_raw_nonzero().get().cast_unsigned(), child.id());
        super::kill_process(pid, Signal::KILL).expect("killed");
        let status = child.wait().expect("waited");
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
    }

    /// The state `/proc/<pid>/stat` says `child` is in, once the kernel told
    /// this process's wait that it is in the state `options` asks for -- or
    /// that it ended -- the report left for the next wait
    /// ([`WaitIdOptions::NOWAIT`]). The wait is bounded by
    /// [`Timeout::Start`]: past it the child is killed, which ends the
    /// wait, and its state is a zombie's then. The kill is a watchdog
    /// thread's of its own, by the child's ID -- its own, unreaped, so no
    /// other process has it -- rather than `atomos_testkit::run::watched`,
    /// which kills by a pidfd: this crate opens none (`pidfd_open` is
    /// atomos-syscall's, which depends on this crate), and its tests reach
    /// no call of atomos-syscall's.
    fn state_once(child: Pid, options: WaitIdOptions) -> char {
        let (answered, heard) = std::sync::mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            // Nothing is sent: the channel closes as the wait is answered.
            if heard.recv_timeout(Timeout::Start.duration())
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                let _ = super::kill_process(child, Signal::KILL);
            }
        });
        let told = super::waitid(
            WaitId::Pid(child),
            options | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        );
        drop(answered);
        watchdog.join().expect("watched");
        assert_eq!(told, Ok(Some(child)), "the kernel's report");
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.as_raw_nonzero()))
            .expect("its status");
        // The state follows the command's name, which is in parentheses.
        stat.rsplit_once(") ")
            .and_then(|(_, rest)| rest.chars().next())
            .expect("a state")
    }

    #[test]
    fn a_signal_is_said_by_its_name() {
        let said = [
            Signal::INT,
            Signal::HUP,
            Signal::KILL,
            Signal::TERM,
            Signal::STOP,
            Signal::CONT,
            Signal::SYS,
            Signal::XFSZ,
            Signal::USR1,
            Signal::USR2,
            Signal::QUIT,
            Signal::TSTP,
            Signal::TTIN,
            Signal::TTOU,
            Signal::from_raw(libc::SIGWINCH),
        ]
        .map(|signal| signal.to_string());
        assert_eq!(
            said,
            [
                "SIGINT",
                "SIGHUP",
                "SIGKILL",
                "SIGTERM",
                "SIGSTOP",
                "SIGCONT",
                "SIGSYS",
                "SIGXFSZ",
                "SIGUSR1",
                "SIGUSR2",
                "SIGQUIT",
                "SIGTSTP",
                "SIGTTIN",
                "SIGTTOU",
                "signal 28"
            ]
        );
    }

    /// Verifies: M22.401. Technique: boundary -- the first real-time
    /// signal and systemd's two. Oracle: specification (glibc's
    /// `SIGRTMIN`, `systemd(1)`).
    #[test]
    fn a_real_time_signal_is_counted_from_the_first_the_c_library_leaves() {
        // glibc keeps the kernel's first two real-time signals, 32 and 33,
        // for its threads: systemd's SIGRTMIN+22 is 56 there.
        assert_eq!(Signal::realtime(0).as_raw(), libc::SIGRTMIN());
        assert_eq!(Signal::realtime(22).as_raw(), 56);
        assert_eq!(Signal::realtime(23).to_string(), "signal 57");
    }

    /// Verifies: REQ-SYSCALL-128. Technique: partition. Oracle: observation.
    /// A signal's disposition read and left as it was -- what a secret's
    /// prompt asks, to leave a signal the program started ignoring ignored:
    /// the three dispositions and a number that is no signal, as
    /// sigaction(2) and signal(7) say -- the default for `SIGTERM`;
    /// `SIGPIPE` ignored by the Rust runtime before `main`; a handler once
    /// [`super::note_signals`] installed one, for `SIGURG`, which no other
    /// test here notes and whose default is to be ignored anyway; `EINVAL`
    /// for signal 0.
    #[test]
    fn a_signal_s_disposition_is_read_and_left_as_it_was() {
        use super::{Disposition, signal_disposition};
        assert_eq!(signal_disposition(Signal::TERM), Ok(Disposition::Default));
        assert_eq!(
            signal_disposition(Signal::from_raw(libc::SIGPIPE)),
            Ok(Disposition::Ignored)
        );
        let urgent = Signal::from_raw(libc::SIGURG);
        super::note_signals(&[urgent]).expect("noted");
        assert_eq!(signal_disposition(urgent), Ok(Disposition::Caught));
        // Asked twice, it is as it was: asking changes nothing.
        assert_eq!(signal_disposition(urgent), Ok(Disposition::Caught));
        assert_eq!(signal_disposition(Signal::from_raw(0)), Err(Errno::INVAL));
    }

    #[test]
    fn a_stopped_process_waits_until_it_is_continued() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (Signal::KILL, kernel::SIGKILL),
            (Signal::TERM, kernel::SIGTERM),
            (Signal::STOP, kernel::SIGSTOP),
            (Signal::CONT, kernel::SIGCONT),
            (Signal::INT, kernel::SIGINT),
            (Signal::HUP, kernel::SIGHUP),
            (Signal::USR1, kernel::SIGUSR1),
            (Signal::SYS, kernel::SIGSYS),
            (Signal::XFSZ, kernel::SIGXFSZ),
            (Signal::USR2, kernel::SIGUSR2),
            (Signal::QUIT, kernel::SIGQUIT),
            (Signal::TSTP, kernel::SIGTSTP),
            (Signal::TTIN, kernel::SIGTTIN),
            (Signal::TTOU, kernel::SIGTTOU),
        ] {
            assert_eq!(ours.as_raw().cast_unsigned(), theirs);
        }
        for (ours, theirs) in [
            (WaitIdOptions::EXITED, kernel::WEXITED),
            (WaitIdOptions::STOPPED, kernel::WSTOPPED),
            (WaitIdOptions::CONTINUED, kernel::WCONTINUED),
            (WaitIdOptions::NOWAIT, kernel::WNOWAIT),
            (WaitIdOptions::NOHANG, kernel::WNOHANG),
        ] {
            assert_eq!(ours.bits(), theirs, "{ours:?}");
        }
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        super::kill_process(pid, Signal::STOP).expect("stopped");
        assert_eq!(
            state_once(pid, WaitIdOptions::STOPPED),
            'T',
            "stopped, as waitid's WSTOPPED said; a zombie: no stop said within the bound"
        );
        // Continued: running again, or already back asleep.
        super::kill_process(pid, Signal::CONT).expect("continued");
        let continued = state_once(pid, WaitIdOptions::CONTINUED);
        assert!(
            matches!(continued, 'R' | 'S'),
            "{continued}: continued, as waitid's WCONTINUED said; a zombie: none said within the bound"
        );
        super::kill_process(pid, Signal::KILL).expect("killed");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn a_process_group_is_signalled_whole() {
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .expect("started");
        let group = Pid::from_child(child.id()).expect("a child's ID");
        super::kill_process_group(group, Signal::TERM).expect("signalled");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGTERM));
        assert_eq!(
            super::kill_process_group(group, Signal::TERM),
            Err(Errno::SRCH)
        );
        assert_eq!(super::kill_process(group, Signal::TERM), Err(Errno::SRCH));
    }

    /// A child that has not ended is no child named, read from the `siginfo_t`
    /// that starts all zero, and one that ended is named by the ID the call
    /// wrote.
    ///
    /// Verifies: SC-4
    #[test]
    fn an_ended_child_is_named_and_left_to_be_reaped() {
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        // Asked at once, it has not ended: no child named.
        let at_once = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
        assert_eq!(super::waitid(WaitId::Pid(pid), at_once), Ok(None));
        super::kill_process(pid, Signal::KILL).expect("killed");
        // Waited for without reaping: the child stays a zombie, named
        // whether asked for by its ID or as any child.
        assert_eq!(
            super::waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT
            ),
            Ok(Some(pid))
        );
        assert_eq!(super::waitid(WaitId::All, at_once), Ok(Some(pid)));
        // Its group is still its own: no other process has its ID.
        assert_eq!(super::kill_process(pid, Signal::KILL), Ok(()));
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
        assert_eq!(
            super::waitid(WaitId::Pid(pid), WaitIdOptions::EXITED),
            Err(Errno::CHILD)
        );
    }

    /// The child started as `sh -c script`, reaped by `wait4`.
    #[expect(
        clippy::zombie_processes,
        reason = "reaped by the call under test, wait4, rather than the standard library's wait"
    )]
    fn reaped(script: &str) -> super::Reaped {
        let child = atomos_testkit::run::command("/bin/sh")
            .args(["-c", script])
            .spawn()
            .expect("started");
        super::wait4(Pid::from_child(child.id()).expect("a child's ID")).expect("reaped")
    }

    /// A shell's loop that spends the processor: about a second of it on a
    /// build VM, never under a tenth.
    const SPENDS: &str = "i=0; while [ $i -lt 400000 ]; do i=$((i + 1)); done";

    // Requirement: a job's processor time is what its processes spent of
    // the processor, never the clock's (CONTRIBUTING §5d rule 45, decision
    // 0279 section 4). Technique: partition -- work, a wait, work done by a
    // descendant the child waited for -- and the boundary of a child that is
    // none. Oracle: getrusage(2)'s definition: a wait spends nothing, a
    // reaped descendant's time is its parent's, and the exit status is the
    // one the program ended with.
    #[test]
    fn a_reaped_child_s_processor_time_is_its_work_and_its_reaped_descendants_never_its_waits() {
        use std::os::unix::process::ExitStatusExt as _;
        use std::time::Duration;
        let working = reaped(&format!("{SPENDS}; exit 3"));
        assert_eq!(
            std::process::ExitStatus::from_raw(working.status).code(),
            Some(3)
        );
        assert!(
            working.processor.total() >= Duration::from_millis(100),
            "{working:?}"
        );
        assert_eq!(
            working.processor.total(),
            working.processor.user + working.processor.system
        );
        // A second of waiting spends next to nothing of the processor.
        let waiting = reaped("sleep 1");
        assert!(
            waiting.processor.total() < Duration::from_millis(100),
            "{waiting:?}"
        );
        // The work of a grandchild its parent waited for is counted with it.
        let delegated = reaped(&format!("/bin/sh -c '{SPENDS}'; exit 0"));
        assert!(
            delegated.processor.total() >= Duration::from_millis(100),
            "{delegated:?}"
        );
        // No child of this process: nothing to reap.
        assert_eq!(
            super::wait4(Pid::from_raw(1).expect("init")),
            Err(Errno::CHILD)
        );
        assert_eq!(super::ProcessorTime::default().total(), Duration::ZERO);
    }

    /// A number no signal has is answered `EINVAL`, by the kernel where it
    /// reaches it, and acted on by no call.
    ///
    /// Verifies: SC-16
    #[test]
    fn a_number_no_signal_has_is_refused_unnoted() {
        assert_eq!(super::note_signals(&[Signal(0)]), Err(Errno::INVAL));
        assert_eq!(
            super::set_parent_process_death_signal(Some(Signal(-1))),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::set_parent_process_death_signal(Some(Signal(4096))),
            Err(Errno::INVAL)
        );
    }
}
