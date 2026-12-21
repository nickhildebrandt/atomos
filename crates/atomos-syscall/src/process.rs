// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `process` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A process: its IDs, the signals it sends, the children it waits for, its
//! limits, its mask of permissions, its session, its root, and the program
//! it becomes.

use std::ffi::CStr;
use std::num::NonZeroI32;
use std::os::fd::{AsFd, OwnedFd, RawFd};

use bitflags::bitflags;

use crate::fs::Mode;
use crate::path::Argument;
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

/// A user's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uid(u32);

impl Uid {
    /// The user of an ID the kernel said.
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The ID itself.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }

    /// Whether it is root's, nought.
    #[must_use]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

/// A group's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gid(u32);

impl Gid {
    /// The group of an ID the kernel said.
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The ID itself.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }
}

/// A signal, as signal(7) numbers it: one of the standard signals and the
/// real-time ones, 1 to 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signal(i32);

impl Signal {
    /// `SIGINT`: interrupted, as by the terminal's `Ctrl-C`.
    pub const INT: Self = Self(libc::SIGINT);
    /// `SIGKILL`: ended at once.
    pub const KILL: Self = Self(libc::SIGKILL);
    /// `SIGTERM`: asked to end.
    pub const TERM: Self = Self(libc::SIGTERM);
    /// `SIGSTOP`: stopped where it is, until `SIGCONT`; it cannot be
    /// caught.
    pub const STOP: Self = Self(libc::SIGSTOP);
    /// `SIGCONT`: a stopped process continued.
    pub const CONT: Self = Self(libc::SIGCONT);
    /// `SIGSYS`: a system call a seccomp filter refuses, which ends the
    /// process.
    pub const SYS: Self = Self(libc::SIGSYS);
    /// `SIGXFSZ`: a file written beyond the process's limit of a file's
    /// size, which ends the process.
    pub const XFSZ: Self = Self(libc::SIGXFSZ);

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
            Self::KILL => "SIGKILL",
            Self::TERM => "SIGTERM",
            Self::STOP => "SIGSTOP",
            Self::CONT => "SIGCONT",
            Self::SYS => "SIGSYS",
            Self::XFSZ => "SIGXFSZ",
            Self(number) => return write!(formatter, "signal {number}"),
        };
        formatter.write_str(name)
    }
}

bitflags! {
    /// `PIDFD_*`: how [`pidfd_open`] opens a process.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PidfdFlags: u32 {
        /// `PIDFD_NONBLOCK`: a wait on it does not block.
        const NONBLOCK = libc::PIDFD_NONBLOCK;
    }
}

/// Which child [`waitid`] waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitId {
    /// `P_PID`: the one with this ID.
    Pid(Pid),
}

bitflags! {
    /// `W*`: what [`waitid`] waits for, and what it leaves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct WaitIdOptions: u32 {
        /// `WEXITED`: a child that ended.
        const EXITED = libc::WEXITED as u32;
        /// `WNOWAIT`: left to be waited for again; the child stays a zombie
        /// until it is.
        const NOWAIT = libc::WNOWAIT as u32;
        /// `WNOHANG`: returns at once where the child has not ended.
        const NOHANG = libc::WNOHANG as u32;
    }
}

/// How a child ended, as [`waitid_pidfd`] says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChildStatus {
    /// It exited with this code (`CLD_EXITED`).
    Exited(i32),
    /// A signal ended it (`CLD_KILLED`).
    Killed(Signal),
    /// A signal ended it, and the kernel dumped its memory (`CLD_DUMPED`).
    Dumped(Signal),
}

/// A resource a process's use of is limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// `RLIMIT_NOFILE`: the descriptors it may have open.
    Nofile,
    /// `RLIMIT_AS`: the bytes of its address space.
    AddressSpace,
    /// `RLIMIT_FSIZE`: the bytes it may make a file grow to; one written
    /// beyond them ends it with [`Signal::XFSZ`].
    FileSize,
    /// `RLIMIT_CORE`: the bytes of a dump of its memory; nought for none.
    Core,
    /// `RLIMIT_CPU`: the seconds of processor time it may use; the soft
    /// limit reached sends `SIGXCPU`, the hard one [`Signal::KILL`].
    ProcessorTime,
}

impl Resource {
    /// The C library's number of the resource.
    const fn raw(self) -> libc::__rlimit_resource_t {
        match self {
            Self::Nofile => libc::RLIMIT_NOFILE,
            Self::AddressSpace => libc::RLIMIT_AS,
            Self::FileSize => libc::RLIMIT_FSIZE,
            Self::Core => libc::RLIMIT_CORE,
            Self::ProcessorTime => libc::RLIMIT_CPU,
        }
    }
}

/// A limit, `struct rlimit`: `None` for none (`RLIM_INFINITY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rlimit {
    /// The soft limit, the one enforced.
    pub current: Option<u64>,
    /// The hard limit, the most the soft one may be raised to.
    pub maximum: Option<u64>,
}

impl Rlimit {
    /// The limit as the call reads it.
    fn raw(self) -> libc::rlimit64 {
        libc::rlimit64 {
            rlim_cur: self.current.unwrap_or(libc::RLIM64_INFINITY),
            rlim_max: self.maximum.unwrap_or(libc::RLIM64_INFINITY),
        }
    }

    /// The limit the call wrote.
    fn of(raw: libc::rlimit64) -> Self {
        let limit = |value| (value != libc::RLIM64_INFINITY).then_some(value);
        Self {
            current: limit(raw.rlim_cur),
            maximum: limit(raw.rlim_max),
        }
    }
}

/// `getuid(2)`: the process's real user.
#[must_use]
pub fn getuid() -> Uid {
    Uid(raw::process::getuid())
}

/// `geteuid(2)`: the process's effective user, the one access is checked
/// for.
#[must_use]
pub fn geteuid() -> Uid {
    Uid(raw::process::geteuid())
}

/// `getgid(2)`: the process's real group.
#[must_use]
pub fn getgid() -> Gid {
    Gid(raw::process::getgid())
}

/// `getegid(2)`: the process's effective group.
#[must_use]
pub fn getegid() -> Gid {
    Gid(raw::process::getegid())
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

/// `pidfd_open(2)`: a descriptor of a process, which names it for as long
/// as it is open, whatever reuses its ID.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process.
pub fn pidfd_open(pid: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
    raw::process::pidfd_open(pid.0.get(), flags.bits())
}

/// Whether the process a descriptor names has ended, reaped or not: a
/// pidfd is ready to read once it has (`pidfd_open(2)`), asked without
/// waiting. A process a check found in its place is only still there where
/// it has not: R22.35 asks it after the check.
///
/// # Errors
///
/// What the kernel answered to `ppoll(2)`, which it answers for no
/// descriptor of a pidfd.
pub fn pidfd_ended(process: impl AsFd) -> Result<bool, Errno> {
    let now = crate::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut asked = [crate::event::PollFd::new(
        &process,
        crate::event::PollFlags::IN,
    )];
    crate::event::poll(&mut asked, Some(&now)).map(|ready| ready > 0)
}

/// `getpid(2)`: this process's ID.
///
/// # Errors
///
/// [`Errno::INVAL`] for an ID no process has, which the kernel never
/// answers and no `Pid` holds.
pub fn getpid() -> Result<Pid, Errno> {
    Pid::from_raw(raw::process::getpid()).ok_or(Errno::INVAL)
}

/// `pidfd_getfd(2)`: a descriptor of this process's own of the file the
/// process `process` names has open as `target`, close-on-exec. A number
/// nobody owns as an `OwnedFd` -- one a C library hands out -- becomes an
/// owned copy this way without being taken over: the kernel looks it up.
///
/// # Errors
///
/// What the kernel answered: [`Errno::BADF`] for a number the process has
/// not open, [`Errno::PERM`] for a process this one may not trace.
pub fn pidfd_getfd(process: impl AsFd, target: RawFd) -> Result<OwnedFd, Errno> {
    raw::process::pidfd_getfd(process.as_fd(), target)
}

/// `pidfd_send_signal(2)`: `signal` sent to the process a descriptor names.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for one that has ended.
pub fn pidfd_send_signal(process: impl AsFd, signal: Signal) -> Result<(), Errno> {
    raw::process::pidfd_send_signal(process.as_fd(), signal.0)
}

/// `waitid(2)`: returns once the child is in the state `options` names.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first.
pub fn waitid(child: WaitId, options: WaitIdOptions) -> Result<(), Errno> {
    let WaitId::Pid(pid) = child;
    raw::process::waitid(pid.0.get().cast_unsigned(), options.bits().cast_signed())
}

/// `waitid(2)` for the child a pidfd names (`P_PIDFD`): how it ended, or
/// `None` where it has not and `options` holds [`WaitIdOptions::NOHANG`].
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first;
/// [`Errno::CHILD`] for a process that is not this one's child, or one
/// already waited for. [`Errno::INVAL`] for a status the kernel never says.
pub fn waitid_pidfd(
    process: impl AsFd,
    options: WaitIdOptions,
) -> Result<Option<ChildStatus>, Errno> {
    let waited = raw::process::waitid_pidfd(process.as_fd(), options.bits().cast_signed())?;
    if waited.pid == 0 {
        return Ok(None);
    }
    ended(waited.code, waited.status).map(Some)
}

/// How a child ended, by the `si_code` and `si_status` of its wait: a
/// code for a stop or a continuation -- which a wait for an end never
/// gives -- is [`Errno::INVAL`].
fn ended(code: i32, status: i32) -> Result<ChildStatus, Errno> {
    match code {
        libc::CLD_EXITED => Ok(ChildStatus::Exited(status)),
        libc::CLD_KILLED => Ok(ChildStatus::Killed(Signal(status))),
        libc::CLD_DUMPED => Ok(ChildStatus::Dumped(Signal(status))),
        _ => Err(Errno::INVAL),
    }
}

/// `prctl(PR_GET_DUMPABLE)`: whether the process may be dumped, and traced
/// by another of its user.
///
/// # Errors
///
/// What the kernel answered, which for this question is nothing it is known
/// to answer.
pub fn dumpable() -> Result<bool, Errno> {
    raw::thread::prctl(libc::PR_GET_DUMPABLE, 0).map(|set| set == 1)
}

/// `prctl(PR_SET_DUMPABLE)`: whether the process may be dumped, and traced
/// by another of its user. Not dumpable, no core of its memory is written,
/// no other process of its user may trace it or read its memory, and its
/// `/proc/<pid>` is root's. Executing a program sets it again.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_dumpable(dumpable: bool) -> Result<(), Errno> {
    raw::thread::prctl(libc::PR_SET_DUMPABLE, u64::from(dumpable)).map(drop)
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
    let number = signal.map_or(0, Signal::as_raw);
    raw::thread::prctl(
        libc::PR_SET_PDEATHSIG,
        libc::c_ulong::try_from(number).map_err(|_| Errno::INVAL)?,
    )
    .map(drop)
}

/// `prctl(PR_GET_PDEATHSIG)`: the signal the end of the thread that started
/// this process sends it, if any.
///
/// # Errors
///
/// What the kernel answered, which for this question is nothing it is known
/// to answer.
pub fn parent_process_death_signal() -> Result<Option<Signal>, Errno> {
    raw::thread::parent_process_death_signal().map(|number| (number != 0).then_some(Signal(number)))
}

/// `umask(2)`: the mask of the permissions new files are made without set;
/// the one before.
#[must_use = "the mask before is what a caller puts back"]
pub fn umask(mask: Mode) -> Mode {
    Mode::from_raw_mode(raw::process::umask(mask.bits()))
}

/// `pivot_root(2)`: `new` made the root of the mount namespace, the old one
/// put at `old`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_ADMIN`.
pub fn pivot_root(new: impl Argument, old: impl Argument) -> Result<(), Errno> {
    new.with_c_str(|new| old.with_c_str(|old| raw::process::pivot_root(new, old)))
}

/// `setsid(2)`: a session of the process's own, with no terminal; its ID.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a group leader;
/// [`Errno::INVAL`] for an ID no process has, which the kernel never
/// answers and no `Pid` holds.
pub fn setsid() -> Result<Pid, Errno> {
    raw::process::setsid().and_then(|pid| Pid::from_raw(pid).ok_or(Errno::INVAL))
}

/// `getrlimit(2)`: the process's limit of `resource`.
///
/// # Errors
///
/// What the kernel answered -- for a resource it knows and this process's
/// own limit, nothing it is known to answer; said rather than taken for
/// no limit.
pub fn getrlimit(resource: Resource) -> Result<Rlimit, Errno> {
    raw::process::prlimit(0, resource.raw(), None).map(Rlimit::of)
}

/// `setrlimit(2)`: the process's limit of `resource` set.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a hard limit raised
/// without `CAP_SYS_RESOURCE`, [`Errno::INVAL`] for a soft one above it.
pub fn setrlimit(resource: Resource, limit: Rlimit) -> Result<(), Errno> {
    raw::process::prlimit(0, resource.raw(), Some(&limit.raw())).map(drop)
}

/// `prlimit(2)`: a process's limit of `resource` set -- this process's for
/// `None` -- and the one before.
///
/// # Errors
///
/// What the kernel answered.
pub fn prlimit(pid: Option<Pid>, resource: Resource, limit: Rlimit) -> Result<Rlimit, Errno> {
    let pid = pid.map_or(0, |pid| pid.0.get());
    raw::process::prlimit(pid, resource.raw(), Some(&limit.raw())).map(Rlimit::of)
}

/// `chdir(2)`: the working directory changed.
///
/// # Errors
///
/// What the kernel answered.
pub fn chdir(path: impl Argument) -> Result<(), Errno> {
    path.with_c_str(raw::fs::chdir)
}

/// `chroot(2)`: the process's root changed. The working directory is left
/// where it was: a caller moves it inside the new root (`chdir("/")`),
/// or the process can walk out of it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_CHROOT`.
pub fn chroot(path: impl Argument) -> Result<(), Errno> {
    path.with_c_str(raw::fs::chroot)
}

/// `execv(3)`: this process becomes the program at `path`, its arguments
/// `arguments`, the first its name, its environment this one's. Returns only
/// where it could not, with why.
#[must_use]
pub fn execv(path: &CStr, arguments: &[&CStr]) -> Errno {
    raw::process::execv(path, arguments)
}

/// A set of signals (`sigset_t`), for [`block_signals`] and [`sigwait`].
#[derive(Clone, Copy)]
pub struct SignalSet(libc::sigset_t);

impl std::fmt::Debug for SignalSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SignalSet").finish_non_exhaustive()
    }
}

impl SignalSet {
    /// The set of `signals` (`sigemptyset(3)`, `sigaddset(3)`).
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a number that is no signal.
    pub fn of(signals: &[Signal]) -> Result<Self, Errno> {
        let numbers: Vec<i32> = signals.iter().map(|signal| signal.0).collect();
        raw::process::signal_set(&numbers).map(Self)
    }
}

/// `pthread_sigmask(3)` with `SIG_BLOCK`: `set`'s signals blocked in the
/// calling thread and in every thread it starts after, so that they wait
/// for a [`sigwait`] instead of ending the process. A program blocks them
/// first, before it starts a thread.
///
/// # Errors
///
/// What the C library answered, which for a set made here is nothing.
pub fn block_signals(set: &SignalSet) -> Result<(), Errno> {
    raw::process::block(&set.0)
}

/// `sigwait(3)`: waits for one of `set`'s signals, blocked before, and
/// takes it.
///
/// # Errors
///
/// What the C library answered, which for a set made here is nothing.
pub fn sigwait(set: &SignalSet) -> Result<Signal, Errno> {
    raw::process::sigwait(&set.0).map(Signal)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::Command;

    use super::{
        ChildStatus, Pid, PidfdFlags, Resource, Rlimit, Signal, SignalSet, WaitId, WaitIdOptions,
        pidfd_ended, waitid_pidfd,
    };
    use crate::Errno;
    use crate::fs::Mode;
    use crate::raw::process::forked;
    use crate::spawn::pidfd_spawn;

    #[test]
    fn the_ids_are_the_process_s_own() {
        use std::os::unix::fs::MetadataExt as _;
        let ours = std::fs::metadata("/proc/self").expect("our own");
        assert_eq!(super::geteuid().as_raw(), ours.uid());
        assert_eq!(super::getegid().as_raw(), ours.gid());
        assert_eq!(super::getuid().as_raw(), ours.uid());
        assert_eq!(super::getgid().as_raw(), ours.gid());
        assert_eq!(super::geteuid().is_root(), ours.uid() == 0);
    }

    #[test]
    fn an_id_is_positive_and_a_child_s_is_its_own() {
        assert_eq!(Pid::from_raw(0), None);
        assert_eq!(Pid::from_raw(-4), None);
        assert_eq!(
            Pid::from_raw(42).map(|pid| pid.as_raw_nonzero().get()),
            Some(42)
        );
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        assert_eq!(pid.as_raw_nonzero().get().cast_unsigned(), child.id());
        super::kill_process(pid, Signal::KILL).expect("killed");
        let status = child.wait().expect("waited");
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
    }

    /// The state `/proc/<pid>/stat` says `child` is in, once it is
    /// `wanted` or its deadline of a minute is gone.
    fn state_once(child: u32, wanted: char) -> char {
        let mut state = '?';
        for _ in 0..6000 {
            let stat = std::fs::read_to_string(format!("/proc/{child}/stat")).expect("its status");
            // The state follows the command's name, which is in parentheses.
            state = stat
                .rsplit_once(") ")
                .and_then(|(_, rest)| rest.chars().next())
                .expect("a state");
            if state == wanted {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        state
    }

    #[test]
    fn a_signal_is_said_by_its_name() {
        let said = [
            Signal::INT,
            Signal::KILL,
            Signal::TERM,
            Signal::STOP,
            Signal::CONT,
            Signal::SYS,
            Signal::XFSZ,
            Signal::from_raw(libc::SIGUSR1),
        ]
        .map(|signal| signal.to_string());
        assert_eq!(
            said,
            [
                "SIGINT",
                "SIGKILL",
                "SIGTERM",
                "SIGSTOP",
                "SIGCONT",
                "SIGSYS",
                "SIGXFSZ",
                "signal 10"
            ]
        );
    }

    #[test]
    fn a_stopped_process_waits_until_it_is_continued() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (Signal::INT, kernel::SIGINT),
            (Signal::KILL, kernel::SIGKILL),
            (Signal::TERM, kernel::SIGTERM),
            (Signal::STOP, kernel::SIGSTOP),
            (Signal::CONT, kernel::SIGCONT),
        ] {
            assert_eq!(ours.as_raw().cast_unsigned(), theirs);
        }
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        super::kill_process(pid, Signal::STOP).expect("stopped");
        assert_eq!(state_once(child.id(), 'T'), 'T');
        super::kill_process(pid, Signal::CONT).expect("continued");
        assert_eq!(state_once(child.id(), 'S'), 'S');
        super::kill_process(pid, Signal::KILL).expect("killed");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn a_process_s_end_is_seen_through_its_pidfd_before_it_is_reaped() {
        let mut child = Command::new("sleep").arg("30").spawn().expect("a child");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd");
        assert_eq!(pidfd_ended(&process), Ok(false), "a running process");
        child.kill().expect("killed");
        // Ended, and not yet reaped: the kernel still has it, as a zombie;
        // a minute at most.
        let ended = (0..6000).any(|_| {
            let ended = pidfd_ended(&process) == Ok(true);
            if !ended {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ended
        });
        assert!(ended, "the end is seen");
        child.wait().expect("reaped");
        assert_eq!(pidfd_ended(&process), Ok(true), "a reaped process");
    }

    #[test]
    fn a_descriptor_of_this_process_is_copied_through_its_pidfd() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            super::getpid().map(|pid| pid.as_raw_nonzero().get().cast_unsigned()),
            Ok(std::process::id())
        );
        let ourselves =
            super::pidfd_open(super::getpid().expect("our ID"), PidfdFlags::empty()).expect("ours");
        let directory = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::create(directory.path().join("file")).expect("made");
        let copy =
            std::fs::File::from(super::pidfd_getfd(&ourselves, file.as_raw_fd()).expect("copied"));
        assert_ne!(copy.as_raw_fd(), file.as_raw_fd());
        assert_eq!(
            copy.metadata().expect("its file").ino(),
            file.metadata().expect("its file").ino()
        );
        assert!(
            crate::io::fcntl_getfd(&copy)
                .expect("its flags")
                .contains(crate::io::FdFlags::CLOEXEC)
        );
        // A number no process has open: above every limit of descriptors.
        assert_eq!(
            super::pidfd_getfd(&ourselves, i32::MAX).map(drop),
            Err(Errno::BADF)
        );
    }

    #[test]
    fn a_process_group_is_signalled_whole() {
        use std::os::unix::process::CommandExt as _;
        let mut child = Command::new("/bin/sleep")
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

    #[test]
    fn a_process_s_descriptor_signals_it_and_waits_for_its_end() {
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("opened");
        super::pidfd_send_signal(&process, Signal::KILL).expect("killed");
        // Waited for without reaping: the child stays for the standard
        // library's own wait.
        super::waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .expect("ended");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
        assert_eq!(
            super::pidfd_send_signal(process.as_fd(), Signal::KILL),
            Err(Errno::SRCH)
        );
        assert_eq!(
            super::waitid(WaitId::Pid(pid), WaitIdOptions::EXITED),
            Err(Errno::CHILD)
        );
        assert_eq!(
            super::pidfd_open(pid, PidfdFlags::NONBLOCK).map(drop),
            Err(Errno::SRCH)
        );
    }

    #[test]
    fn the_mask_is_set_and_the_one_before_handed_back() {
        // In a child: the mask is the process's, and the test's threads
        // make files.
        let status = forked(|| {
            let before = super::umask(Mode::from_raw_mode(0o027));
            super::umask(before).as_raw_mode() == 0o027
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_session_of_its_own_is_had_once() {
        let status = forked(|| {
            let session = super::setsid();
            session.map(|pid| pid.as_raw_nonzero().get().cast_unsigned()) == Ok(std::process::id())
                && super::setsid() == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_limit_is_read_lowered_and_raised_again() {
        let status = forked(|| {
            let limit = super::getrlimit(Resource::Nofile).expect("read");
            let lowered = Rlimit {
                current: Some(64),
                maximum: limit.maximum,
            };
            super::setrlimit(Resource::Nofile, lowered).is_ok()
                && super::getrlimit(Resource::Nofile).expect("read") == lowered
                && super::prlimit(None, Resource::Nofile, limit) == Ok(lowered)
                && super::getrlimit(Resource::Nofile).expect("read") == limit
                // A soft limit above the hard one is refused.
                && super::setrlimit(
                    Resource::Nofile,
                    Rlimit { current: None, maximum: limit.maximum },
                ) == Err(Errno::INVAL)
        });
        assert_eq!(status, 0);
        let child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let limit = super::getrlimit(Resource::Nofile).expect("read");
        assert_eq!(
            super::prlimit(Some(pid), Resource::Nofile, limit).map(|_| ()),
            Ok(())
        );
        let mut child = child;
        child.kill().expect("killed");
        child.wait().expect("waited");
        assert_eq!(
            Rlimit::of(libc::rlimit64 {
                rlim_cur: libc::RLIM64_INFINITY,
                rlim_max: 7
            }),
            Rlimit {
                current: None,
                maximum: Some(7)
            }
        );
    }

    #[test]
    fn the_working_directory_is_changed_in_a_process_of_its_own() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().to_path_buf();
        let status = forked(|| {
            super::chdir(&path).is_ok()
                && std::env::current_dir().is_ok_and(|now| now == path)
                && super::chdir("/nonexistent/atomos") == Err(Errno::NOENT)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_program_is_become_and_a_missing_one_said() {
        let status = forked(|| {
            let _ = super::execv(c"/bin/true", &[c"true"]);
            false
        });
        assert_eq!(status, 0, "/bin/true ran and ended well");
        let status = forked(|| {
            let _ = super::execv(c"/bin/sh", &[c"sh", c"-c", c"exit 7"]);
            false
        });
        assert_eq!(libc::WEXITSTATUS(status), 7, "its arguments reached it");
        assert_eq!(
            super::execv(c"/nonexistent/atomos", &[c"atomos"]),
            Errno::NOENT
        );
    }

    #[test]
    fn a_root_that_is_not_there_is_never_entered() {
        // Asked of this process, unprivileged or root alike: the path is
        // looked up first and is not there, so nothing changes. (Entering
        // one that is there is held in a namespace of the test's own, whose
        // child no longer sees where coverage is written.)
        assert_eq!(super::chroot("/nonexistent/atomos-root"), Err(Errno::NOENT));
        // pivot_root asks for the right to mount before it looks.
        let pivoted = super::pivot_root("/nonexistent/atomos-new", "/nonexistent/atomos-old");
        assert!(
            matches!(pivoted, Err(Errno::PERM | Errno::NOENT)),
            "{pivoted:?}"
        );
    }

    #[test]
    fn a_child_is_waited_for_by_its_pidfd_however_it_ended() {
        let exited =
            pidfd_spawn(c"/bin/sh", &[c"sh", c"-c", c"exit 7"], &[], &[]).expect("started");
        assert_eq!(
            waitid_pidfd(&exited, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Exited(7)))
        );
        // Waited for once: it is no child any more.
        assert_eq!(
            waitid_pidfd(&exited, WaitIdOptions::EXITED),
            Err(Errno::CHILD)
        );
        let waiting = pidfd_spawn(c"/bin/sleep", &[c"sleep", c"60"], &[], &[]).expect("started");
        assert_eq!(
            waitid_pidfd(&waiting, WaitIdOptions::EXITED | WaitIdOptions::NOHANG),
            Ok(None)
        );
        super::pidfd_send_signal(&waiting, Signal::KILL).expect("killed");
        assert_eq!(
            waitid_pidfd(&waiting, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
    }

    #[test]
    fn a_signal_is_the_kernel_s_number_for_it() {
        use linux_raw_sys::general as kernel;
        assert_eq!(Signal::SYS.as_raw().cast_unsigned(), kernel::SIGSYS);
        assert_eq!(Signal::XFSZ.as_raw().cast_unsigned(), kernel::SIGXFSZ);
        assert_eq!(Signal::from_raw(libc::SIGKILL), Signal::KILL);
    }

    #[test]
    fn a_process_made_undumpable_says_so_and_its_proc_entry_is_root_s() {
        use linux_raw_sys::prctl as kernel;
        assert_eq!(
            libc::PR_GET_DUMPABLE.cast_unsigned(),
            kernel::PR_GET_DUMPABLE
        );
        assert_eq!(
            libc::PR_SET_DUMPABLE.cast_unsigned(),
            kernel::PR_SET_DUMPABLE
        );
        let status = forked(|| {
            super::dumpable() == Ok(true)
                && super::set_dumpable(false).is_ok()
                && super::dumpable() == Ok(false)
                // Its own /proc entry is root's now.
                && std::fs::metadata("/proc/self/fd").is_ok_and(|status| {
                    use std::os::unix::fs::MetadataExt as _;
                    status.uid() == 0
                })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn the_signal_a_parent_s_end_sends_is_set_and_taken_away() {
        use linux_raw_sys::prctl as kernel;
        assert_eq!(
            libc::PR_SET_PDEATHSIG.cast_unsigned(),
            kernel::PR_SET_PDEATHSIG
        );
        assert_eq!(
            libc::PR_GET_PDEATHSIG.cast_unsigned(),
            kernel::PR_GET_PDEATHSIG
        );
        let status = forked(|| {
            super::parent_process_death_signal() == Ok(None)
                && super::set_parent_process_death_signal(Some(Signal::KILL)).is_ok()
                && super::parent_process_death_signal() == Ok(Some(Signal::KILL))
                && super::set_parent_process_death_signal(None).is_ok()
                && super::parent_process_death_signal() == Ok(None)
                // No signal has these numbers.
                && super::set_parent_process_death_signal(Some(Signal::from_raw(-1)))
                    == Err(Errno::INVAL)
                && super::set_parent_process_death_signal(Some(Signal::from_raw(99)))
                    == Err(Errno::INVAL)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_wait_s_code_says_how_a_child_ended_and_a_stop_is_no_end() {
        // Every end the kernel says, without a dump needing to be written:
        // where a child is dumped is the machine's, its limit and its
        // `core_pattern`, not the test's.
        assert_eq!(
            super::ended(libc::CLD_EXITED, 3),
            Ok(ChildStatus::Exited(3))
        );
        assert_eq!(
            super::ended(libc::CLD_KILLED, libc::SIGKILL),
            Ok(ChildStatus::Killed(Signal::KILL))
        );
        assert_eq!(
            super::ended(libc::CLD_DUMPED, libc::SIGQUIT),
            Ok(ChildStatus::Dumped(Signal::from_raw(libc::SIGQUIT)))
        );
        assert_eq!(super::ended(libc::CLD_STOPPED, 19), Err(Errno::INVAL));
        assert_eq!(super::ended(libc::CLD_CONTINUED, 18), Err(Errno::INVAL));
    }

    #[test]
    fn the_limits_of_memory_a_file_a_dump_and_processor_time_are_lowered() {
        use linux_raw_sys::general as kernel;
        for (resource, number) in [
            (Resource::AddressSpace, kernel::RLIMIT_AS),
            (Resource::FileSize, kernel::RLIMIT_FSIZE),
            (Resource::Core, kernel::RLIMIT_CORE),
            (Resource::Nofile, kernel::RLIMIT_NOFILE),
            (Resource::ProcessorTime, kernel::RLIMIT_CPU),
        ] {
            assert_eq!(resource.raw(), number, "{resource:?}");
        }
        // A file's limit lowered, not to nought: an instrumented child
        // writes its coverage counters as it ends, and nought would end it
        // by `SIGXFSZ` there. atomos-confinement's breakers show nought.
        let status = forked(|| {
            [
                (Resource::AddressSpace, 1 << 40),
                (Resource::FileSize, 1 << 40),
                (Resource::Core, 0),
                (Resource::ProcessorTime, 3600),
            ]
            .into_iter()
            .all(|(resource, bytes)| {
                let limit = Rlimit {
                    current: Some(bytes),
                    maximum: Some(bytes),
                };
                super::setrlimit(resource, limit).is_ok() && super::getrlimit(resource) == Ok(limit)
            })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_blocked_signal_waits_for_sigwait() {
        // In a child of its own, whose one thread blocks SIGTERM, signals
        // itself and takes the signal: the test process's other threads
        // never see it.
        let status = forked(|| {
            let set = SignalSet::of(&[Signal::TERM, Signal::INT]).expect("a set");
            super::block_signals(&set).expect("blocked");
            let pid = Pid::from_raw(std::process::id().cast_signed()).expect("ours");
            super::kill_process(pid, Signal::TERM).expect("signalled");
            super::sigwait(&set) == Ok(Signal::TERM)
        });
        assert_eq!(status, 0);
        assert_eq!(
            SignalSet::of(&[Signal(0)]).map(drop),
            Err(Errno::INVAL),
            "0 is no signal"
        );
        assert_eq!(
            format!("{:?}", SignalSet::of(&[]).expect("empty")),
            "SignalSet { .. }"
        );
        assert_eq!(Signal::INT.as_raw(), libc::SIGINT);
    }
}
