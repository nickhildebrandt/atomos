// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/process/syscalls.rs`,
//! `src/backend/libc/process/wait.rs`, `src/pid.rs`, `src/process/id.rs`,
//! `src/process/kill.rs`, `src/process/prctl.rs`, `src/process/umask.rs`,
//! `src/process/wait.rs`, `src/signal.rs`; the signals noted, a signal's
//! disposition set and read, `raise`, `wait4`, `close_range` and
//! `kill_every_process` are atomos's own.
//!
//! A process's own: its ID and its process group, the signals it sends,
//! raises, notes and ignores, the children and the process groups it ends
//! and waits for -- to their end, or as they stop and continue --, the
//! orphans it takes in, the parent whose end it hears, and its mask of
//! permissions.

use std::num::NonZeroI32;
use std::os::fd::{AsRawFd as _, BorrowedFd};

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
    /// `SIGPIPE`: a write to a pipe or socket nobody reads any more, which
    /// ends the process unless it ignores the signal.
    pub const PIPE: Self = Self(libc::SIGPIPE);
    /// `SIGCHLD`: a child ended, stopped or continued.
    pub const CHLD: Self = Self(libc::SIGCHLD);
    /// `SIGTTIN`: a read from the terminal by a process of a background
    /// group, which stops it.
    pub const TTIN: Self = Self(libc::SIGTTIN);
    /// `SIGTTOU`: a write to the terminal, or a change of its settings, by
    /// a process of a background group, which stops it.
    pub const TTOU: Self = Self(libc::SIGTTOU);
    /// `SIGWINCH`: the terminal's size changed.
    pub const WINCH: Self = Self(libc::SIGWINCH);

    /// `SIGRTMIN+offset`: a real-time signal, counted from the first the C
    /// library leaves to programs, as `systemd(1)` names the ones it takes
    /// -- `SIGRTMIN+22` sets its log level to debug, `SIGRTMIN+23` restores
    /// it. An offset whose sum no `i32` holds gives the nearest one that
    /// does, a number no signal has, which every call refuses (`EINVAL`).
    #[must_use]
    pub fn realtime(offset: i32) -> Self {
        Self(libc::SIGRTMIN().saturating_add(offset))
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
            Self::PIPE => "SIGPIPE",
            Self::CHLD => "SIGCHLD",
            Self::TTIN => "SIGTTIN",
            Self::TTOU => "SIGTTOU",
            Self::WINCH => "SIGWINCH",
            Self(number) => return write!(formatter, "signal {number}"),
        };
        formatter.write_str(name)
    }
}

/// Which child [`waitid`] waits for.
#[derive(Debug, Clone, Copy)]
pub enum WaitId<'a> {
    /// `P_PID`: the one with this ID.
    Pid(Pid),
    /// `P_PGID`: any of those in the process group of this ID -- a job's.
    Group(Pid),
    /// `P_PIDFD`: the one a pidfd names, whatever reuses its ID.
    Pidfd(BorrowedFd<'a>),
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
    // A `Pid` is positive, so its negation is exact: it never saturates.
    raw::process::kill(group.0.get().saturating_neg(), signal.0)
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

/// What became of a child [`waitid`] waited for, as its `si_code` and
/// `si_status` say it (wait(2)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitStatus {
    /// `CLD_EXITED`: it exited with this code.
    Exited(i32),
    /// `CLD_KILLED`: a signal ended it.
    Killed(Signal),
    /// `CLD_DUMPED`: a signal ended it, and the kernel dumped its memory.
    Dumped(Signal),
    /// `CLD_STOPPED`: a signal stopped it -- `SIGTSTP` of the terminal's
    /// suspend character, `SIGTTIN` or `SIGTTOU` of a background read or
    /// write, or `SIGSTOP`; told only where [`WaitIdOptions::STOPPED`] was
    /// asked.
    Stopped(Signal),
    /// `CLD_CONTINUED`: `SIGCONT` continued it; told only where
    /// [`WaitIdOptions::CONTINUED`] was asked.
    Continued,
    /// `CLD_TRAPPED`: a signal or an event stopped it while this process
    /// traces it; told a tracer whatever it asked, so that a wait for any
    /// child's end hears it as it happened.
    Trapped(Signal),
}

impl WaitStatus {
    /// The status of a wait's `si_code` and `si_status`: every `CLD_*`
    /// code wait(2) names; any other, which the kernel never writes, is
    /// [`Errno::INVAL`].
    fn of(code: i32, status: i32) -> Result<Self, Errno> {
        match code {
            libc::CLD_EXITED => Ok(Self::Exited(status)),
            libc::CLD_KILLED => Ok(Self::Killed(Signal(status))),
            libc::CLD_DUMPED => Ok(Self::Dumped(Signal(status))),
            libc::CLD_STOPPED => Ok(Self::Stopped(Signal(status))),
            libc::CLD_CONTINUED => Ok(Self::Continued),
            libc::CLD_TRAPPED => Ok(Self::Trapped(Signal(status))),
            _ => Err(Errno::INVAL),
        }
    }
}

/// A child [`waitid`] waited for: which, and what became of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Waited {
    /// Its ID.
    pub pid: Pid,
    /// What became of it.
    pub status: WaitStatus,
}

/// `waitid(2)`: the child `child` names once it is in a state `options`
/// names -- ended, stopped or continued -- and what became of it; `None`
/// where [`WaitIdOptions::NOHANG`] found none in it yet. A child is reaped
/// by a wait for its end without [`WaitIdOptions::NOWAIT`]; a stop or a
/// continuation is told once.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first,
/// [`Errno::CHILD`] where there is no such child, [`Errno::INVAL`] for no
/// state asked. [`Errno::INVAL`] too for a code wait(2) names none of, which
/// the kernel never writes, and an ID no process has, which the kernel
/// answers no such wait. A tracer is told its tracee's stops, whatever it
/// asked, as [`WaitStatus::Trapped`].
pub fn waitid(child: WaitId<'_>, options: WaitIdOptions) -> Result<Option<Waited>, Errno> {
    let (kind, id) = match child {
        WaitId::Pid(pid) => (libc::P_PID, pid.0.get().cast_unsigned()),
        WaitId::Group(group) => (libc::P_PGID, group.0.get().cast_unsigned()),
        WaitId::Pidfd(process) => (libc::P_PIDFD, process.as_raw_fd().cast_unsigned()),
        WaitId::All => (libc::P_ALL, 0),
    };
    let waited = raw::process::waitid(kind, id, options.bits().cast_signed())?;
    if waited.pid == 0 {
        return Ok(None);
    }
    Ok(Some(Waited {
        pid: Pid::from_raw(waited.pid).ok_or(Errno::INVAL)?,
        status: WaitStatus::of(waited.code, waited.status)?,
    }))
}

/// `setpgid(2)`: the process `pid` -- this one, for `None` -- put in the
/// process group `group` -- a new one it leads, for `None`. A shell puts
/// each process of a job in the job's group; a child that has executed a
/// program can no longer be moved.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ACCESS`] for a child that has
/// executed a program, [`Errno::PERM`] for a group of another session or a
/// session's leader, [`Errno::SRCH`] for a process that is neither this
/// one nor its child.
pub fn setpgid(pid: Option<Pid>, group: Option<Pid>) -> Result<(), Errno> {
    let raw = |pid: Option<Pid>| pid.map_or(0, |pid| pid.0.get());
    raw::process::setpgid(raw(pid), raw(group))
}

/// `getpgid(2)`: the process group of the process `pid` -- this one, for
/// `None`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process.
/// [`Errno::INVAL`] for a group whose leader this process's PID namespace
/// does not hold, which the kernel answers as nought.
pub fn getpgid(pid: Option<Pid>) -> Result<Pid, Errno> {
    raw::process::getpgid(pid.map_or(0, |pid| pid.0.get()))
        .and_then(|group| Pid::from_raw(group).ok_or(Errno::INVAL))
}

/// `getpgrp(2)`: this process's process group.
///
/// # Errors
///
/// [`Errno::INVAL`] for a group whose leader this process's PID namespace
/// does not hold, which the kernel answers as nought.
pub fn getpgrp() -> Result<Pid, Errno> {
    Pid::from_raw(raw::process::getpgrp()).ok_or(Errno::INVAL)
}

/// What a signal does when it comes, as [`set_signal_action`] sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalAction {
    /// `SIG_DFL`: what signal(7) says it does by default -- it ends the
    /// process, stops it, or is ignored.
    Default,
    /// `SIG_IGN`: nothing; kept so across `execve(2)` and by every child.
    /// `SIGKILL` and `SIGSTOP` cannot be ignored. An ignored `SIGCHLD` has a
    /// meaning of its own: every child is reaped as it ends, and a wait
    /// for one answers [`Errno::CHILD`].
    Ignore,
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

/// `sigaction(2)`: `signal`'s action set as `action` says, whatever it
/// was -- a handler [`note_signals`] installed among them; what it was
/// before. A shell ignores `SIGTTOU` to take its terminal back, and a
/// command sets `SIGPIPE`'s default to end as a write to a closed pipe
/// ends a program.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a number that is no
/// signal, or `SIGKILL` and `SIGSTOP`, whose action cannot be changed;
/// nothing is changed then.
pub fn set_signal_action(signal: Signal, action: SignalAction) -> Result<Disposition, Errno> {
    raw::process::set_signal_action(signal.0, action).map(disposition)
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

/// `raise(3)`: `signal` sent to the calling thread, and acted on before
/// the call returns where it is not blocked -- a command that ends by the
/// signal that ended its work, `SIGPIPE` at its default above all, ends so.
///
/// # Errors
///
/// What the C library answered: [`Errno::INVAL`] for a number that is no
/// signal.
pub fn raise(signal: Signal) -> Result<(), Errno> {
    raw::process::raise(signal.0)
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
    /// The most memory it, or a descendant it waited for, held resident at
    /// once, in bytes (`ru_maxrss`, which the kernel counts in KiB): the
    /// larger of its own and its reaped descendants' (getrusage(2)).
    pub peak: u64,
}

/// `wait4(2)`: the child `pid` waited for to its end and reaped -- at once
/// where it has ended already -- how it ended, what it and every
/// descendant it waited for spent of the processor, and the most memory
/// one of them held at once.
///
/// # Errors
///
/// What the kernel answered: [`Errno::CHILD`] where `pid` is no child of
/// this process, or one already reaped; [`Errno::INTR`] where a signal
/// whose handler does not restart the call came first.
pub fn wait4(pid: Pid) -> Result<Reaped, Errno> {
    let (status, usage) = raw::process::wait4(pid.0.get())?;
    // Seconds of at most `i64::MAX` and fewer than a second's microseconds
    // more, as the kernel writes them: the sum never saturates.
    let duration = |time: libc::timeval| {
        std::time::Duration::from_secs(u64::try_from(time.tv_sec).unwrap_or(0)).saturating_add(
            std::time::Duration::from_micros(u64::try_from(time.tv_usec).unwrap_or(0)),
        )
    };
    Ok(Reaped {
        status,
        processor: ProcessorTime {
            user: duration(usage.ru_utime),
            system: duration(usage.ru_stime),
        },
        peak: u64::try_from(usage.ru_maxrss)
            .unwrap_or(0)
            .saturating_mul(1024),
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

    use super::{Pid, Signal, WaitId, WaitIdOptions, WaitStatus, Waited};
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
            Signal::PIPE,
            Signal::CHLD,
            Signal::TTIN,
            Signal::TTOU,
            Signal::WINCH,
            Signal::from_raw(libc::SIGURG),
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
                "SIGPIPE",
                "SIGCHLD",
                "SIGTTIN",
                "SIGTTOU",
                "SIGWINCH",
                "signal 23"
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

    /// Verifies: M22.401. Technique: boundary -- the largest offset, whose
    /// sum no `i32` holds. Oracle: specification -- signal(7) numbers no
    /// signal past 64, and `sigaction(2)` refuses such a number (`EINVAL`).
    #[test]
    fn a_real_time_offset_past_every_number_is_no_signal_and_refused() {
        let past = Signal::realtime(i32::MAX);
        assert_eq!(past.as_raw(), i32::MAX);
        assert_eq!(super::note_signals(&[past]), Err(Errno::INVAL));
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

    /// Verifies: REQ-SYSCALL-122, M24.63 (the stop/continue wait). Technique: state
    /// transition -- running, stopped, continued, killed -- waited for by
    /// the child's ID and by its group. Oracle: wait(2): `WSTOPPED` tells a
    /// stop by its signal, `WCONTINUED` a continuation, each once; and
    /// `/proc/<pid>/stat`'s state (proc(5)) while the child is stopped.
    #[test]
    fn a_stopped_process_is_told_stopped_and_continued_by_the_one_wait() {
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
            (Signal::PIPE, kernel::SIGPIPE),
            (Signal::CHLD, kernel::SIGCHLD),
            (Signal::TTIN, kernel::SIGTTIN),
            (Signal::TTOU, kernel::SIGTTOU),
            (Signal::WINCH, kernel::SIGWINCH),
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
            .process_group(0)
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let changes = WaitIdOptions::STOPPED | WaitIdOptions::CONTINUED;
        super::kill_process(pid, Signal::TSTP).expect("stopped");
        assert_eq!(
            super::waitid(WaitId::Pid(pid), WaitIdOptions::STOPPED),
            Ok(Some(Waited {
                pid,
                status: WaitStatus::Stopped(Signal::TSTP)
            }))
        );
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).expect("stat");
        assert!(stat.contains(") T "), "{stat}");
        // A stop is told once: asked again at once, nothing.
        assert_eq!(
            super::waitid(WaitId::Pid(pid), changes | WaitIdOptions::NOHANG),
            Ok(None)
        );
        super::kill_process_group(pid, Signal::CONT).expect("continued");
        assert_eq!(
            super::waitid(WaitId::Group(pid), WaitIdOptions::CONTINUED),
            Ok(Some(Waited {
                pid,
                status: WaitStatus::Continued
            }))
        );
        super::kill_process(pid, Signal::STOP).expect("stopped");
        assert_eq!(
            super::waitid(WaitId::Group(pid), changes).map(|waited| waited.map(|w| w.status)),
            Ok(Some(WaitStatus::Stopped(Signal::STOP)))
        );
        super::kill_process(pid, Signal::KILL).expect("killed");
        assert_eq!(
            super::waitid(
                WaitId::Group(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT
            ),
            Ok(Some(Waited {
                pid,
                status: WaitStatus::Killed(Signal::KILL)
            }))
        );
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
        // A descriptor that names no process is refused as a pidfd.
        let file = std::fs::File::open("/proc/self/status").expect("a file");
        assert_eq!(
            super::waitid(
                WaitId::Pidfd(std::os::fd::AsFd::as_fd(&file)),
                WaitIdOptions::EXITED
            ),
            Err(Errno::BADF)
        );
        // No state asked is no wait.
        assert_eq!(
            super::waitid(WaitId::Pid(pid), WaitIdOptions::NOHANG),
            Err(Errno::INVAL)
        );
    }

    /// Verifies: REQ-SYSCALL-122, M24.63. Technique: equivalence partition over every code
    /// `waitid` writes. Oracle: wait(2)'s `CLD_*` codes, through
    /// linux-raw-sys's values of the kernel's header.
    #[test]
    fn every_code_a_wait_says_is_a_status_and_no_other_is() {
        use linux_raw_sys::general as kernel;
        let code = |raw: u32| i32::try_from(raw).expect("small");
        assert_eq!(
            [
                WaitStatus::of(code(kernel::CLD_EXITED), 3),
                WaitStatus::of(code(kernel::CLD_KILLED), 9),
                WaitStatus::of(code(kernel::CLD_DUMPED), 6),
                WaitStatus::of(code(kernel::CLD_STOPPED), 20),
                WaitStatus::of(code(kernel::CLD_CONTINUED), 18),
                WaitStatus::of(code(kernel::CLD_TRAPPED), 5),
                WaitStatus::of(0, 0),
                WaitStatus::of(code(kernel::CLD_CONTINUED) + 1, 0),
            ],
            [
                Ok(WaitStatus::Exited(3)),
                Ok(WaitStatus::Killed(Signal::KILL)),
                Ok(WaitStatus::Dumped(Signal::ABRT)),
                Ok(WaitStatus::Stopped(Signal::TSTP)),
                Ok(WaitStatus::Continued),
                Ok(WaitStatus::Trapped(Signal(libc::SIGTRAP))),
                Err(Errno::INVAL),
                Err(Errno::INVAL),
            ]
        );
    }

    /// Verifies: M24.63 (process groups). Technique: state transition -- a
    /// child in this process's group, then put in its own, then refused a
    /// move once it executed a program. Oracle: setpgid(2), getpgid(2) and
    /// `/proc/<pid>/stat`'s group (proc(5)).
    #[test]
    fn a_child_s_group_is_read_and_a_child_that_executed_is_not_moved() {
        // The child says a line once it runs the program it executed: the
        // start returns as the kernel lets the parent go, inside the
        // child's `execve`, before it marks the child as one that executed.
        let mut child = atomos_testkit::run::command("/bin/sh")
            .args(["-c", "echo ran; exec sleep 60"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("started");
        let mut said = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().expect("its output")),
            &mut said,
        )
        .expect("its line");
        assert_eq!(said, "ran\n");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let ours = super::getpgrp().expect("this process's group");
        assert_eq!(super::getpgid(None), Ok(ours));
        assert_eq!(super::getpgid(Some(pid)), Ok(ours));
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).expect("stat");
        let group = stat
            .rsplit_once(") ")
            .and_then(|(_, rest)| rest.split(' ').nth(2))
            .expect("its group");
        assert_eq!(group, ours.as_raw_nonzero().to_string());
        // A child that has executed a program keeps its group.
        assert_eq!(super::setpgid(Some(pid), None), Err(Errno::ACCESS));
        // Nor is a process that is no child moved, nor a group asked of one
        // that is gone.
        let init = Pid::from_raw(1).expect("init");
        assert_eq!(super::setpgid(Some(init), None), Err(Errno::SRCH));
        super::kill_process(pid, Signal::KILL).expect("killed");
        child.wait().expect("waited");
        assert_eq!(super::getpgid(Some(pid)), Err(Errno::SRCH));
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
        // In a group of its own, so that no other test's child is named by
        // the wait for its group.
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        // Asked at once, it has not ended: no child named.
        let at_once = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
        assert_eq!(super::waitid(WaitId::Pid(pid), at_once), Ok(None));
        super::kill_process(pid, Signal::KILL).expect("killed");
        // Waited for without reaping: the child stays a zombie, named
        // whether asked for by its ID or by its group.
        let killed = Some(Waited {
            pid,
            status: WaitStatus::Killed(Signal::KILL),
        });
        assert_eq!(
            super::waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT
            ),
            Ok(killed)
        );
        assert_eq!(super::waitid(WaitId::Group(pid), at_once), Ok(killed));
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

    /// Verifies: a reaped child's peak is the most memory it, or a
    /// descendant it waited for, held resident at once, in bytes -- what
    /// the decode helper's peak under a thumbnail's bound is read by
    /// (attack-r30-1). Technique: partition -- a program that fills 64 MiB,
    /// a shell whose child fills them, a shell that holds little.
    /// Oracle: getrusage(2)'s `ru_maxrss` (the larger of a process's own
    /// and its reaped descendants', in KiB) and dd's one buffer of `bs`
    /// bytes, which a read of `/dev/zero` fills page by page.
    #[test]
    fn a_reaped_child_s_peak_is_the_most_it_or_a_waited_descendant_held() {
        const HOLDS: u64 = 64 << 20;
        const FILLS: &str = "dd if=/dev/zero of=/dev/null bs=64M count=1 2>/dev/null";
        let filling = reaped(FILLS);
        assert!(filling.peak >= HOLDS, "{filling:?}");
        let delegated = reaped(&format!("/bin/sh -c '{FILLS}'; exit 0"));
        assert!(delegated.peak >= HOLDS, "{delegated:?}");
        let little = reaped("exit 0");
        assert!(little.peak > 0 && little.peak < HOLDS, "{little:?}");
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
