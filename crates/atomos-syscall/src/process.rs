// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `process` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A process: its IDs, the signals it sends, the children it waits for, its
//! limits, its mask of permissions, its session, its root, and the program
//! it becomes.

use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd, RawFd};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, WaitIdOptions};
use bitflags::bitflags;

use crate::fs::Mode;
use crate::path::Argument;
use crate::raw;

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

bitflags! {
    /// `PIDFD_*`: how [`pidfd_open`] opens a process.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PidfdFlags: u32 {
        /// `PIDFD_NONBLOCK`: a wait on it does not block.
        const NONBLOCK = libc::PIDFD_NONBLOCK;
        /// `PIDFD_THREAD` (Linux 6.9): a descriptor of one thread -- any
        /// thread, not only a thread group's leader -- which is ready to
        /// read once that thread has ended.
        const THREAD = libc::PIDFD_THREAD;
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
    /// `RLIMIT_RTTIME`: the microseconds of processor time a thread under a
    /// realtime policy may use without a call that blocks; past the soft
    /// limit the kernel sends `SIGXCPU`, past the hard one [`Signal::KILL`].
    RealtimeTime,
    /// `RLIMIT_STACK`: the bytes the main thread's stack may grow to, its
    /// arguments and environment at its top among them; the kernel reads
    /// it as the stack grows, so a limit lowered while the program runs
    /// holds, and a growth past it ends the program with `SIGSEGV`.
    Stack,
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
            Self::RealtimeTime => libc::RLIMIT_RTTIME,
            Self::Stack => libc::RLIMIT_STACK,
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

/// `pidfd_open(2)`: a descriptor of a process, which names it for as long
/// as it is open, whatever reuses its ID.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process.
pub fn pidfd_open(pid: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
    raw::process::pidfd_open(pid.as_raw_nonzero().get(), flags.bits())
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
    raw::process::pidfd_send_signal(process.as_fd(), signal.as_raw())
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

/// `waitid(2)` for the child a pidfd names (`P_PIDFD`) with `WSTOPPED`,
/// `WEXITED` and `WNOWAIT`: once it is stopped, the signal that stopped it;
/// `None` where it has ended. Either is left to be waited for again -- an
/// end above all, by [`waitid_pidfd`] -- so that a caller that only looks
/// at a stopped child takes nothing from the one that reaps it. A stopped
/// process runs no instruction of its own until it is continued or killed,
/// so that nothing it does changes what it holds while that is read.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first;
/// [`Errno::CHILD`] for a process that is not this one's child, or one
/// already reaped. [`Errno::INVAL`] for a status the kernel never says.
pub fn waitid_pidfd_stopped(process: impl AsFd) -> Result<Option<Signal>, Errno> {
    let waited = raw::process::waitid_pidfd(
        process.as_fd(),
        libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT,
    )?;
    stopped(waited.code, waited.status)
}

/// What a wait for a stop or an end says, by the `si_code` and `si_status`
/// of the wait: the signal of a stop; `None` for an end; a continuation,
/// which a wait without `WCONTINUED` is never told of, or a trap, which
/// only a tracer is told of, is [`Errno::INVAL`].
fn stopped(code: i32, status: i32) -> Result<Option<Signal>, Errno> {
    match code {
        libc::CLD_STOPPED => Ok(Some(Signal::from_raw(status))),
        libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED => Ok(None),
        _ => Err(Errno::INVAL),
    }
}

/// How a child ended, by the `si_code` and `si_status` of its wait: a
/// code for a stop or a continuation -- which a wait for an end never
/// gives -- is [`Errno::INVAL`].
fn ended(code: i32, status: i32) -> Result<ChildStatus, Errno> {
    match code {
        libc::CLD_EXITED => Ok(ChildStatus::Exited(status)),
        libc::CLD_KILLED => Ok(ChildStatus::Killed(Signal::from_raw(status))),
        libc::CLD_DUMPED => Ok(ChildStatus::Dumped(Signal::from_raw(status))),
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

/// `prctl(PR_GET_THP_DISABLE)`: whether the process's memory is kept off
/// transparent huge pages ([`set_transparent_huge_pages_disabled`]).
///
/// # Errors
///
/// What the kernel answered, which for this question is nothing it is known
/// to answer.
pub fn transparent_huge_pages_disabled() -> Result<bool, Errno> {
    raw::thread::prctl(libc::PR_GET_THP_DISABLE, 0).map(|set| set == 1)
}

/// `prctl(PR_SET_THP_DISABLE)`: the process's memory kept off transparent
/// huge pages, or let on them again. Kept off, no page fault gives it a
/// huge page and `khugepaged` collapses none of its ranges into one; the
/// huge pages it holds already stay. The programs it executes and its
/// children inherit it. For a process that reserves memory it touches
/// sparsely: where huge pages are `always`, a range of 2 MiB with one page
/// of it touched may be 2 MiB held.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_transparent_huge_pages_disabled(disabled: bool) -> Result<(), Errno> {
    raw::thread::prctl(libc::PR_SET_THP_DISABLE, u64::from(disabled)).map(drop)
}

/// `mallopt(M_MMAP_THRESHOLD)`: every allocation of `bytes` or more mapped
/// on its own by the C library's allocator, and given back to the kernel
/// when it is freed, the threshold fixed. Without it glibc raises the
/// threshold to the size of each mapped allocation freed, up to 32 MiB,
/// so that the next allocations of that size come from the heap -- which
/// keeps what they free for the process, resident, however long it runs.
///
/// # Errors
///
/// `EINVAL` for a threshold past what the C library's `int` holds, or
/// one its allocator does not take.
pub fn set_mapped_allocation_threshold(bytes: u32) -> Result<(), Errno> {
    let bytes = libc::c_int::try_from(bytes).map_err(|_| Errno::INVAL)?;
    took(raw::process::mallopt(libc::M_MMAP_THRESHOLD, bytes))
}

/// `mallopt(3)`'s answer as a result: it returns 1 where it took the value
/// and 0, with no `errno` set, where it did not: older C libraries refused
/// an `M_MMAP_THRESHOLD` past half their heap's largest size, and Debian
/// 13's took 64 MiB, so no test of the call itself reaches the refusal.
fn took(accepted: bool) -> Result<(), Errno> {
    if accepted { Ok(()) } else { Err(Errno::INVAL) }
}

/// `umask(2)`: the mask of the permissions new files are made without set;
/// the one before.
#[must_use = "the mask before is what a caller puts back"]
pub fn umask(mask: Mode) -> Mode {
    Mode::from_raw_mode(atomos_syscall_process::process::umask(mask.bits()))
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
    let pid = pid.map_or(0, |pid| pid.as_raw_nonzero().get());
    raw::process::prlimit(pid, resource.raw(), Some(&limit.raw())).map(Rlimit::of)
}

/// A thread's scheduling policy, as sched(7) names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchedulingPolicy {
    /// `SCHED_OTHER`: time shared, by the thread's nice value.
    Other,
    /// `SCHED_BATCH`: time shared, as a thread that is never interactive.
    Batch,
    /// `SCHED_IDLE`: only where nothing else wants the processor.
    Idle,
    /// `SCHED_FIFO`: realtime, run until it blocks or yields.
    Fifo,
    /// `SCHED_RR`: realtime, in turns of a time slice with the threads of
    /// its priority.
    RoundRobin,
}

impl SchedulingPolicy {
    /// Every policy.
    pub const ALL: [Self; 5] = [
        Self::Other,
        Self::Batch,
        Self::Idle,
        Self::Fifo,
        Self::RoundRobin,
    ];

    /// The kernel's number of the policy.
    const fn raw(self) -> libc::c_int {
        match self {
            Self::Other => libc::SCHED_OTHER,
            Self::Batch => libc::SCHED_BATCH,
            Self::Idle => libc::SCHED_IDLE,
            Self::Fifo => libc::SCHED_FIFO,
            Self::RoundRobin => libc::SCHED_RR,
        }
    }

    /// The policy of the kernel's number; none for a number of no policy
    /// here (`SCHED_DEADLINE`, 6, among them).
    fn of(raw: libc::c_int) -> Option<Self> {
        Self::ALL.into_iter().find(|policy| policy.raw() == raw)
    }
}

/// How a thread is scheduled: its policy, its static priority -- 1 to 99
/// under [`SchedulingPolicy::Fifo`] and [`SchedulingPolicy::RoundRobin`], 0
/// under every other -- and whether a child it makes starts without them
/// (`SCHED_RESET_ON_FORK`): under `SCHED_OTHER` at nice 0, its realtime
/// policy not inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scheduling {
    /// The policy.
    pub policy: SchedulingPolicy,
    /// The static priority.
    pub priority: u32,
    /// Whether a child starts without the policy and priority.
    pub reset_on_fork: bool,
}

/// `sched_setscheduler(2)`: the thread `thread` scheduled as `scheduling`
/// says, `SCHED_RESET_ON_FORK` with the policy where it asks for it. On
/// Linux the call takes a thread's ID, and acts on that thread alone.
///
/// # Errors
///
/// [`Errno::INVAL`] for a priority no `int` holds, before the call; what the
/// kernel answered: [`Errno::INVAL`] for a priority the policy does not
/// take, [`Errno::PERM`] for a realtime policy asked without
/// `CAP_SYS_NICE` or a `RLIMIT_RTPRIO` that allows it, or for another
/// user's thread, [`Errno::SRCH`] for no such thread.
pub fn sched_setscheduler(thread: Pid, scheduling: Scheduling) -> Result<(), Errno> {
    let priority = libc::c_int::try_from(scheduling.priority).map_err(|_| Errno::INVAL)?;
    let reset = if scheduling.reset_on_fork {
        libc::SCHED_RESET_ON_FORK
    } else {
        0
    };
    raw::process::sched_setscheduler(
        thread.as_raw_nonzero().get(),
        scheduling.policy.raw() | reset,
        priority,
    )
}

/// `sched_getscheduler(2)` and `sched_getparam(2)`: how the thread `thread`
/// is scheduled.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such thread.
/// [`Errno::INVAL`] for a policy of none of [`SchedulingPolicy::ALL`],
/// `SCHED_DEADLINE` among them, or a priority below nought, which the
/// kernel never says.
pub fn sched_getscheduler(thread: Pid) -> Result<Scheduling, Errno> {
    let thread = thread.as_raw_nonzero().get();
    let said = raw::process::sched_getscheduler(thread)?;
    let priority = raw::process::sched_getparam(thread)?;
    let policy = SchedulingPolicy::of(said & !libc::SCHED_RESET_ON_FORK).ok_or(Errno::INVAL)?;
    Ok(Scheduling {
        policy,
        priority: u32::try_from(priority).map_err(|_| Errno::INVAL)?,
        reset_on_fork: said & libc::SCHED_RESET_ON_FORK != 0,
    })
}

/// `setpriority(2)` of `PRIO_PROCESS`: the nice value of the thread
/// `thread`, -20 to 19. On Linux a nice value is a thread's own, and the
/// call takes a thread's ID and acts on that thread alone.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ACCESS`] for a value below the
/// thread's own without `CAP_SYS_NICE` or a `RLIMIT_NICE` that allows it,
/// [`Errno::SRCH`] for no such thread.
pub fn set_nice(thread: Pid, nice: i32) -> Result<(), Errno> {
    raw::process::setpriority(thread.as_raw_nonzero().get().cast_unsigned(), nice)
}

/// The processors a mask of `sched_setaffinity(2)` holds: 1024, as the C
/// library's `cpu_set_t` does.
const PROCESSORS: usize = 1024;

/// The bits of one word of a mask.
const WORD: usize = libc::c_ulong::BITS as usize;

/// `sched_setaffinity(2)`: the thread `thread` run only on the processors
/// numbered `processors`.
///
/// # Errors
///
/// [`Errno::INVAL`] for a processor number of 1024 or above, before the
/// call; what the kernel answered: [`Errno::INVAL`] for no processor the
/// thread may have, [`Errno::PERM`] for another user's thread,
/// [`Errno::SRCH`] for no such thread.
pub fn sched_setaffinity(thread: Pid, processors: &[usize]) -> Result<(), Errno> {
    let mut mask = [0; PROCESSORS / WORD];
    for processor in processors {
        *mask.get_mut(processor / WORD).ok_or(Errno::INVAL)? |= 1 << (processor % WORD);
    }
    raw::process::sched_setaffinity(thread.as_raw_nonzero().get(), &mask)
}

/// `sched_getaffinity(2)`: the processors the thread `thread` may run on,
/// by number, in order.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such thread.
pub fn sched_getaffinity(thread: Pid) -> Result<Vec<usize>, Errno> {
    let mut mask = [0; PROCESSORS / WORD];
    let written = raw::process::sched_getaffinity(thread.as_raw_nonzero().get(), &mut mask)?;
    Ok((0..written.saturating_mul(8))
        .filter(|processor| {
            mask.get(processor / WORD)
                .is_some_and(|word| word & (1 << (processor % WORD)) != 0)
        })
        .collect())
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
        let numbers: Vec<i32> = signals.iter().map(|signal| signal.as_raw()).collect();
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
    raw::process::sigwait(&set.0).map(Signal::from_raw)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::process::ExitStatusExt as _;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::{WaitId, WaitIdOptions, waitid};
    use atomos_testkit::run::watched;
    use atomos_testkit::timeout::Timeout;

    use super::{
        ChildStatus, Pid, PidfdFlags, Resource, Rlimit, Scheduling, SchedulingPolicy, Signal,
        SignalSet, pidfd_ended, sched_getaffinity, sched_getscheduler, sched_setaffinity,
        sched_setscheduler, set_nice, waitid_pidfd, waitid_pidfd_stopped,
    };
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
    fn a_process_s_descriptor_signals_it_and_waits_for_its_end() {
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("opened");
        super::pidfd_send_signal(&process, Signal::KILL).expect("killed");
        // Waited for without reaping: the child stays for the standard
        // library's own wait.
        waitid(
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
            waitid(WaitId::Pid(pid), WaitIdOptions::EXITED),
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
        let child = atomos_testkit::run::command("/bin/sleep")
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

    /// `execv` runs a program with every argument of the vector it was handed,
    /// and says a program that is not there.
    ///
    /// Verifies: SC-9
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "execv, which this test runs in a child to see it become a program and say a missing one (ci/owners.tsv)"
    )]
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
    #[expect(
        clippy::disallowed_methods,
        reason = "pidfd_spawn, whose children this test waits for (ci/owners.tsv)"
    )]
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
    #[expect(
        clippy::disallowed_methods,
        reason = "pidfd_spawn, whose children this test waits for (ci/owners.tsv)"
    )]
    fn a_stopped_child_is_seen_by_its_pidfd_and_left_for_its_reaper() {
        let stopping =
            pidfd_spawn(c"/bin/sh", &[c"sh", c"-c", c"kill -STOP $$"], &[], &[]).expect("started");
        // Only looked at: the stop is said again, and the child has not
        // ended for a wait for its end. Read before the child is killed, so
        // that a failed assertion leaves no stopped process behind; the
        // first wait bounded, its child killed at the bound, which ends it.
        let said = [
            watched(stopping.as_fd(), Timeout::Start, || {
                waitid_pidfd_stopped(&stopping)
            })
            .expect("watched"),
            waitid_pidfd_stopped(&stopping),
        ];
        let running = waitid_pidfd(&stopping, WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
        super::pidfd_send_signal(&stopping, Signal::KILL).expect("killed");
        assert_eq!(said, [Ok(Some(Signal::STOP)); 2]);
        assert_eq!(running, Ok(None));
        assert_eq!(
            waitid_pidfd(&stopping, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
        // A child that ends without stopping: said as no stop, and its end
        // is still its reaper's to take.
        let ending =
            pidfd_spawn(c"/bin/sh", &[c"sh", c"-c", c"exit 5"], &[], &[]).expect("started");
        assert_eq!(
            watched(ending.as_fd(), Timeout::Start, || waitid_pidfd_stopped(
                &ending
            ))
            .expect("watched"),
            Ok(None)
        );
        assert_eq!(
            waitid_pidfd(&ending, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Exited(5)))
        );
        assert_eq!(waitid_pidfd_stopped(&ending), Err(Errno::CHILD));
    }

    #[test]
    fn a_wait_for_a_stop_says_the_stop_s_signal_an_end_as_none_and_nothing_else() {
        use linux_raw_sys::general as kernel;
        assert_eq!(
            super::stopped(libc::CLD_STOPPED, libc::SIGTSTP),
            Ok(Some(Signal::from_raw(libc::SIGTSTP)))
        );
        for end in [libc::CLD_EXITED, libc::CLD_KILLED, libc::CLD_DUMPED] {
            assert_eq!(super::stopped(end, 9), Ok(None), "{end}");
        }
        // Neither is asked for: a continuation needs `WCONTINUED`, a trap a
        // tracer.
        assert_eq!(super::stopped(libc::CLD_CONTINUED, 18), Err(Errno::INVAL));
        assert_eq!(super::stopped(libc::CLD_TRAPPED, 5), Err(Errno::INVAL));
        // The C library's numbers are the kernel's.
        for (ours, theirs) in [
            (libc::WSTOPPED, kernel::WSTOPPED),
            (libc::WEXITED, kernel::WEXITED),
            (libc::WNOWAIT, kernel::WNOWAIT),
            (libc::CLD_EXITED, kernel::CLD_EXITED),
            (libc::CLD_KILLED, kernel::CLD_KILLED),
            (libc::CLD_DUMPED, kernel::CLD_DUMPED),
            (libc::CLD_TRAPPED, kernel::CLD_TRAPPED),
            (libc::CLD_STOPPED, kernel::CLD_STOPPED),
            (libc::CLD_CONTINUED, kernel::CLD_CONTINUED),
        ] {
            assert_eq!(ours.cast_unsigned(), theirs, "{ours}");
        }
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
        let map = std::fs::read_to_string("/proc/self/uid_map").expect("the namespace's user map");
        let root = root_as_seen(&map, overflow_uid());
        let user = super::geteuid().as_raw();
        // Dumpable, the child's entry is its user's; undumpable, root's as
        // its namespace shows root. Where the user is not that root -- every
        // run but one as its namespace's root -- the first owner is the
        // breaker of the second: an entry that is not root's.
        let owner = || {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata("/proc/self/fd").map(|status| status.uid())
        };
        let status = forked(|| {
            owner().is_ok_and(|uid| uid == user)
                && super::dumpable() == Ok(true)
                && super::set_dumpable(false).is_ok()
                && super::dumpable() == Ok(false)
                // Its own /proc entry is root's now.
                && owner().is_ok_and(|uid| uid == root)
        });
        assert_eq!(status, 0, "the user {user}, root as seen {root} ({map})");
    }

    /// Verifies: REQ-COMPOSITOR-11. Technique: state-transition. Oracle: observation.
    ///
    /// A process kept off transparent huge pages and let on them again, each
    /// read back by `PR_GET_THP_DISABLE` and by the kernel's own word of the
    /// process in `/proc/self/status` (`THP_enabled`).
    #[test]
    fn a_process_kept_off_huge_pages_says_so_and_its_status_shows_it() {
        use linux_raw_sys::prctl as kernel;
        assert_eq!(
            libc::PR_GET_THP_DISABLE.cast_unsigned(),
            kernel::PR_GET_THP_DISABLE
        );
        assert_eq!(
            libc::PR_SET_THP_DISABLE.cast_unsigned(),
            kernel::PR_SET_THP_DISABLE
        );
        let shown = || {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|status| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix("THP_enabled:"))
                        .map(|value| value.trim().to_owned())
                })
        };
        // In a child of its own, so that the test's process keeps the
        // setting it was started with.
        let status = forked(|| {
            super::set_transparent_huge_pages_disabled(true).is_ok()
                && super::transparent_huge_pages_disabled() == Ok(true)
                && shown().as_deref() == Some("0")
                && super::set_transparent_huge_pages_disabled(false).is_ok()
                && super::transparent_huge_pages_disabled() == Ok(false)
                && shown().as_deref() == Some("1")
        });
        assert_eq!(status, 0, "the kernel's word: {:?}", shown());
    }

    /// Verifies: REQ-COMPOSITOR-10. Technique: partition. Oracle: observation.
    ///
    /// An allocation past the threshold, freed, is given back to the kernel
    /// with the threshold fixed, and kept by the process without it -- glibc
    /// raising the threshold past it at the first one freed --, each read
    /// from the kernel's account of the process's anonymous memory
    /// (`RssAnon` in `/proc/self/status`); and a threshold past what the C
    /// library's `int` holds is refused.
    #[test]
    fn a_large_allocation_freed_goes_back_to_the_kernel_with_the_threshold_fixed() {
        /// Large enough that no free space an arena of the test's holds
        /// already could take it.
        const LARGE: usize = 8 << 20;
        let anonymous = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            status
                .lines()
                .find_map(|line| line.strip_prefix("RssAnon:"))
                .and_then(|value| value.trim().strip_suffix(" kB"))
                .and_then(|kib| kib.trim().parse::<u64>().ok())
        };
        // Allocated whole, written, and freed; then the same once more: what
        // the process holds after the second, beyond what it held after the
        // first, in KiB; none where the kernel's account was not read.
        let kept = || {
            drop(std::hint::black_box(vec![1_u8; LARGE]));
            let before = anonymous()?;
            drop(std::hint::black_box(vec![1_u8; LARGE]));
            Some(anonymous()?.saturating_sub(before))
        };
        let fixed = forked(|| {
            super::set_mapped_allocation_threshold(128 << 10).is_ok()
                && kept().is_some_and(|kib| kib < 1024)
        });
        assert_eq!(fixed, 0, "the threshold fixed, the second allocation kept");
        let raised = forked(|| kept().is_some_and(|kib| kib >= 4096));
        assert_eq!(raised, 0, "without it, the second allocation given back");
        assert_eq!(
            super::set_mapped_allocation_threshold(u32::MAX),
            Err(Errno::INVAL)
        );
    }

    /// Verifies: REQ-COMPOSITOR-10. Technique: partition. Oracle:
    /// specification (`mallopt(3)`: 1 where the value is taken, 0 where it
    /// is not, and no `errno`).
    ///
    /// The allocator's answer, both of its classes: taken is no error, and
    /// a value it did not take is refused as an invalid argument.
    #[test]
    fn the_allocator_s_answer_is_no_error_where_it_took_the_value_and_einval_where_not() {
        assert_eq!(super::took(true), Ok(()));
        assert_eq!(super::took(false), Err(Errno::INVAL));
    }

    /// Whom the kernel makes the owner of an undumpable process's `/proc`
    /// entries, as a process of the user namespace whose map is `uid_map`
    /// sees it, where that is the namespace the process's program was
    /// started in (proc(5), `PR_SET_DUMPABLE`; `user_namespaces(7)`): the
    /// namespace's own root, where the map holds it; else the initial
    /// namespace's root, shown as the overflow ID, `overflow`, as every
    /// unmapped ID is. A namespace that maps the initial root without its
    /// own is one only a privileged process makes, and is not modelled.
    fn root_as_seen(uid_map: &str, overflow: u32) -> u32 {
        let maps_its_root = uid_map.lines().any(|extent| {
            let mut fields = extent.split_whitespace();
            fields.next() == Some("0") && fields.nth(1).is_some_and(|count| count != "0")
        });
        if maps_its_root { 0 } else { overflow }
    }

    /// The ID the kernel shows for one a namespace does not map
    /// (`/proc/sys/kernel/overflowuid`, `user_namespaces(7)`).
    fn overflow_uid() -> u32 {
        std::fs::read_to_string("/proc/sys/kernel/overflowuid")
            .expect("the overflow ID")
            .trim()
            .parse()
            .expect("a number")
    }

    #[test]
    fn root_is_the_namespace_s_own_where_it_maps_one_and_the_overflow_id_elsewhere() {
        // The initial namespace, and one of a range of subordinate IDs whose
        // root is its maker: their own root.
        assert_eq!(root_as_seen("         0          0 4294967295\n", 65534), 0);
        assert_eq!(root_as_seen("0 1000 1\n1 100000 65536\n", 65534), 0);
        // One that maps its maker alone, as the flakes stage's network of a
        // binary's own does: the overflow ID, as the kernel reads it.
        assert_eq!(
            root_as_seen("      1000       1000          1\n", 65534),
            65534
        );
        assert_eq!(root_as_seen("1000 1000 1\n", 4242), 4242);
        // A namespace whose map is not written yet maps nothing.
        assert_eq!(root_as_seen("", 65534), 65534);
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
    fn the_limits_of_memory_a_file_a_dump_processor_time_and_the_stack_are_lowered() {
        use linux_raw_sys::general as kernel;
        for (resource, number) in [
            (Resource::AddressSpace, kernel::RLIMIT_AS),
            (Resource::FileSize, kernel::RLIMIT_FSIZE),
            (Resource::Core, kernel::RLIMIT_CORE),
            (Resource::Nofile, kernel::RLIMIT_NOFILE),
            (Resource::ProcessorTime, kernel::RLIMIT_CPU),
            (Resource::Stack, kernel::RLIMIT_STACK),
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
                (Resource::Stack, 512 << 10),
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
    fn a_process_s_end_is_seen_through_its_pidfd_before_it_is_reaped() {
        let mut child = atomos_testkit::run::command("sleep")
            .arg("30")
            .spawn()
            .expect("a child");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd");
        assert_eq!(pidfd_ended(&process), Ok(false), "a running process");
        child.kill().expect("killed");
        // Ended, and not yet reaped: the kernel still has it, as a zombie,
        // and says so by the pidfd ready to read -- waited for a minute at
        // most, as this crate cannot reach atomos-testkit's categories,
        // which depend on it (§5d rule 35).
        let minute = crate::time::Timespec {
            tv_sec: 60,
            tv_nsec: 0,
        };
        let ready = crate::event::poll(
            &mut [crate::event::PollFd::new(
                &process,
                crate::event::PollFlags::IN,
            )],
            Some(&minute),
        )
        .expect("its end waited for");
        assert_eq!(ready, 1, "the end is seen");
        assert_eq!(pidfd_ended(&process), Ok(true), "an ended process");
        child.wait().expect("reaped");
        assert_eq!(pidfd_ended(&process), Ok(true), "a reaped process");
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
            atomos_syscall_process::process::kill_process(pid, Signal::TERM).expect("signalled");
            super::sigwait(&set) == Ok(Signal::TERM)
        });
        assert_eq!(status, 0);
        assert_eq!(
            SignalSet::of(&[Signal::from_raw(0)]).map(drop),
            Err(Errno::INVAL),
            "0 is no signal"
        );
        assert_eq!(
            format!("{:?}", SignalSet::of(&[]).expect("empty")),
            "SignalSet { .. }"
        );
        assert_eq!(Signal::INT.as_raw(), libc::SIGINT);
    }
    /// What `asked` answers on a thread of its own, handed that thread's
    /// ID: the test harness's thread is left as it was scheduled.
    fn on_a_thread<T: Send + 'static>(asked: impl FnOnce(Pid) -> T + Send + 'static) -> T {
        std::thread::spawn(move || asked(crate::thread::gettid().expect("our own")))
            .join()
            .expect("the thread ended well")
    }

    /// A thread's ID that no thread has: one above the highest the kernel
    /// hands out.
    fn nobody() -> Pid {
        let highest: i32 = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .expect("the highest ID")
            .trim()
            .parse()
            .expect("a number");
        Pid::from_raw(highest + 1).expect("an ID")
    }

    #[test]
    fn a_thread_is_scheduled_as_asked_and_read_back_so() {
        // Each on a thread of its own: an unprivileged thread neither
        // leaves `SCHED_IDLE` nor drops `SCHED_RESET_ON_FORK` once set.
        for asked in [
            Scheduling {
                policy: SchedulingPolicy::Batch,
                priority: 0,
                reset_on_fork: false,
            },
            Scheduling {
                policy: SchedulingPolicy::Idle,
                priority: 0,
                reset_on_fork: false,
            },
            Scheduling {
                policy: SchedulingPolicy::Other,
                priority: 0,
                reset_on_fork: true,
            },
        ] {
            let said = on_a_thread(move |thread| {
                sched_setscheduler(thread, asked).map(|()| sched_getscheduler(thread))
            });
            assert_eq!(said, Ok(Ok(asked)));
        }
    }

    #[test]
    fn a_realtime_policy_is_given_to_whom_may_have_it_and_refused_to_others() {
        // CAP_SYS_NICE, or a realtime priority limit of 1 or more.
        let nice = crate::thread::capabilities().is_ok_and(|sets| {
            sets.effective
                .contains(crate::thread::CapabilitySet::from_bits_retain(1 << 23))
        });
        let limits = std::fs::read_to_string("/proc/self/limits").expect("our limits");
        let allowed = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max realtime priority"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|soft| soft.parse::<u64>().ok())
            .is_some_and(|soft| soft >= 1);
        let asked = Scheduling {
            policy: SchedulingPolicy::RoundRobin,
            priority: 1,
            reset_on_fork: true,
        };
        let (set, read) = on_a_thread(move |thread| {
            let set = sched_setscheduler(thread, asked);
            (set, sched_getscheduler(thread).expect("read"))
        });
        if nice || allowed {
            assert_eq!(set, Ok(()));
            assert_eq!(read, asked);
        } else {
            assert_eq!(set, Err(Errno::PERM));
            assert_eq!(read.policy, SchedulingPolicy::Other);
        }
    }

    #[test]
    fn a_priority_no_int_holds_and_a_thread_nobody_is_are_refused() {
        let own = crate::thread::gettid().expect("our own");
        let unheld = Scheduling {
            policy: SchedulingPolicy::Other,
            priority: u32::MAX,
            reset_on_fork: false,
        };
        assert_eq!(sched_setscheduler(own, unheld), Err(Errno::INVAL));
        let usual = Scheduling {
            priority: 0,
            ..unheld
        };
        assert_eq!(sched_setscheduler(nobody(), usual), Err(Errno::SRCH));
        assert_eq!(sched_getscheduler(nobody()), Err(Errno::SRCH));
        // A policy of no number here, SCHED_DEADLINE's, is none.
        assert_eq!(SchedulingPolicy::of(6), None);
        for policy in SchedulingPolicy::ALL {
            assert_eq!(SchedulingPolicy::of(policy.raw()), Some(policy));
        }
    }

    /// The nice value of this process's thread `thread`, as `/proc` says
    /// it: the 19th field of its `stat`, counted past the name's closing
    /// bracket.
    fn nice_of(thread: Pid) -> i32 {
        let stat =
            std::fs::read_to_string(format!("/proc/self/task/{}/stat", thread.as_raw_nonzero()))
                .expect("its stat");
        let (_, after) = stat.rsplit_once(')').expect("its name closed");
        after
            .split_whitespace()
            .nth(16)
            .and_then(|nice| nice.parse().ok())
            .expect("its nice value")
    }

    #[test]
    fn a_thread_s_nice_value_is_raised_as_asked_and_lowered_only_by_whom_may() {
        // One above its own -- the test may run niced already, at most to
        // 19, the highest -- and back below it.
        let (asked, raised, lowered) = on_a_thread(|thread| {
            let asked = (nice_of(thread) + 1).min(19);
            let raised = set_nice(thread, asked).map(|()| nice_of(thread));
            (asked, raised, set_nice(thread, asked - 1))
        });
        assert_eq!(raised, Ok(asked));
        // Below its own, an unprivileged thread is refused, and a thread
        // with CAP_SYS_NICE or a RLIMIT_NICE that allows it is not.
        assert!(
            matches!(lowered, Ok(()) | Err(Errno::ACCESS)),
            "{lowered:?}"
        );
        assert_eq!(set_nice(nobody(), 0), Err(Errno::SRCH));
    }

    #[test]
    fn a_thread_runs_on_the_processors_asked_and_is_read_back_so() {
        let own = crate::thread::gettid().expect("our own");
        let allowed = sched_getaffinity(own).expect("ours");
        let last = *allowed.last().expect("one");
        let (set, read) = on_a_thread(move |thread| {
            let set = sched_setaffinity(thread, &[last]);
            (set, sched_getaffinity(thread))
        });
        assert_eq!(set, Ok(()));
        assert_eq!(read, Ok(vec![last]));
        // A number no mask holds, before the call; no processor at all,
        // and nobody, the kernel's refusals.
        assert_eq!(sched_setaffinity(own, &[1024]), Err(Errno::INVAL));
        assert_eq!(sched_setaffinity(own, &[]), Err(Errno::INVAL));
        assert_eq!(sched_setaffinity(nobody(), &[last]), Err(Errno::SRCH));
        assert_eq!(sched_getaffinity(nobody()), Err(Errno::SRCH));
        assert_eq!(sched_getaffinity(own), Ok(allowed));
    }

    #[test]
    fn a_thread_s_descriptor_names_one_thread_and_says_its_end() {
        let (told, heard) = std::sync::mpsc::channel();
        let (end, ending) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            told.send(crate::thread::gettid().expect("its own"))
                .expect("told");
            let _ = ending.recv();
        });
        let tid = heard.recv().expect("its ID");
        // Not a thread group's leader: no descriptor of a process.
        assert_eq!(
            super::pidfd_open(tid, PidfdFlags::empty()).map(drop),
            Err(Errno::INVAL)
        );
        let descriptor = super::pidfd_open(tid, PidfdFlags::THREAD).expect("opened");
        assert_eq!(pidfd_ended(&descriptor), Ok(false), "a running thread");
        end.send(()).expect("ended");
        thread.join().expect("joined");
        // Joined once it left its code; the kernel says it ended a moment
        // later: a minute at most.
        let ended = (0..6000).any(|_| {
            let ended = pidfd_ended(&descriptor) == Ok(true);
            if !ended {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the thread's pidfd asked every 10 ms; the event it should wait on instead: the pidfd readable, polled with the remaining bound"
                )]
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ended
        });
        assert!(ended, "the end is said");
    }

    #[test]
    fn a_realtime_time_limit_is_set_and_read_back() {
        let status = forked(|| {
            let limit = super::getrlimit(Resource::RealtimeTime).expect("read");
            let lowered = Rlimit {
                current: Some(200_000),
                maximum: Some(200_000),
            };
            super::setrlimit(Resource::RealtimeTime, lowered).is_ok()
                && super::getrlimit(Resource::RealtimeTime) == Ok(lowered)
                && std::fs::read_to_string("/proc/self/limits").is_ok_and(|limits| {
                    limits.lines().any(|line| {
                        line.starts_with("Max realtime timeout")
                            && line.split_whitespace().nth(3) == Some("200000")
                            && line.split_whitespace().nth(4) == Some("200000")
                    })
                })
                // The hard limit raised again is refused to a process
                // without CAP_SYS_RESOURCE, and taken by one with it.
                && matches!(
                    super::setrlimit(Resource::RealtimeTime, limit),
                    Ok(()) | Err(Errno::PERM)
                )
        });
        assert_eq!(status, 0);
    }
}
