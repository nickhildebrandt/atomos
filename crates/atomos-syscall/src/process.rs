// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/process/chdir.rs`, `src/process/chroot.rs`,
//! `src/process/id.rs`, `src/process/pidfd.rs`, `src/process/pidfd_getfd.rs`,
//! `src/process/pivot_root.rs`, `src/process/prctl.rs`,
//! `src/process/priority.rs`, `src/process/umask.rs`, `src/process/wait.rs`,
//! `src/thread/sched.rs`, `src/ugid.rs`; the wait by a pidfd, the scheduler's
//! policy, the signal set, `execve` with an environment of its own and the
//! ID of a pidfd's process by glibc's `pidfd_getpid` are atomos's own.
//!
//! A process: its IDs, the signals it sends, the children it waits for, its
//! mask of permissions, its session, its root, and the program it becomes.
//! Its limits are atomos-syscall-process's `limit` (decision 0200).

use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, WaitId, WaitIdOptions, WaitStatus, waitid};
use bitflags::bitflags;

use crate::fs::Mode;
use crate::path::Argument;
use crate::raw;
use crate::raw::thread::IntegerOption;

/// A user's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uid(u32);

impl Uid {
    /// The user of an ID the kernel said.
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The user of the ID `raw` -- one a file or an account names.
    ///
    /// # Errors
    ///
    /// `EINVAL` for `u32::MAX`, `(uid_t) -1`, which names no user: chown(2)
    /// reads it as "leave the owner", which [`fs::fchownat`](crate::fs::fchownat)
    /// is told by `None`, never by an ID.
    pub const fn new(raw: u32) -> Result<Self, Errno> {
        if raw == u32::MAX {
            Err(Errno::INVAL)
        } else {
            Ok(Self(raw))
        }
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

    /// The group of the ID `raw`.
    ///
    /// # Errors
    ///
    /// `EINVAL` for `u32::MAX`, `(gid_t) -1`, which names no group, as
    /// [`Uid::new`] says of a user.
    pub const fn new(raw: u32) -> Result<Self, Errno> {
        if raw == u32::MAX {
            Err(Errno::INVAL)
        } else {
            Ok(Self(raw))
        }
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
/// as it is open, whatever reuses its ID: through the one wrapper of the
/// call, atomos-syscall-process's.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process.
pub fn pidfd_open(pid: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
    atomos_syscall_process::process::pidfd_open(pid, flags.bits())
}

/// [`pidfd_open`] of `child`, a child of this process the standard
/// library started: asked while it is unreaped -- its ID is its own until
/// it is reaped -- so that the descriptor names that process whatever
/// reuses its ID later.
///
/// # Errors
///
/// [`Errno::SRCH`] where its ID names no process -- reaped already -- or
/// what else the kernel answered.
pub fn pidfd_of_child(child: &std::process::Child, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
    pidfd_open(Pid::from_child(child.id()).ok_or(Errno::SRCH)?, flags)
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
    pidfd_ended_within(process, Duration::ZERO)
}

/// Whether the process or the thread ([`PidfdFlags::THREAD`]) a descriptor
/// names ends within `within`, reaped or not: the wait blocks until the
/// kernel makes the pidfd ready to read (`pidfd_open(2)`), or until
/// `within` has passed; a `within` past what an [`Instant`] can hold is no
/// bound.
/// A thread another joined has left its code, and the kernel says it ended
/// a moment later: this is the wait for that moment. A signal handled
/// meanwhile ([`Errno::INTR`]) ends no wait: it is asked again for the
/// time left.
///
/// # Errors
///
/// What the kernel answered to `ppoll(2)` but [`Errno::INTR`], which it
/// answers for no descriptor of a pidfd.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-syscall's own wait, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
)]
pub fn pidfd_ended_within(process: impl AsFd, within: Duration) -> Result<bool, Errno> {
    let deadline = Instant::now().checked_add(within);
    crate::io::retry_on_intr(|| {
        let left = deadline.map(|deadline| {
            crate::time::Timespec::from(deadline.saturating_duration_since(Instant::now()))
        });
        let mut asked = [crate::event::PollFd::new(
            &process,
            crate::event::PollFlags::IN,
        )];
        crate::event::poll(&mut asked, left.as_ref())
    })
    .map(|ready| ready > 0)
}

/// The magic number of pidfs, the file system every pidfd is a file of
/// since Linux 6.9 (`PIDFS_MAGIC`, `include/uapi/linux/magic.h`).
const PIDFS_MAGIC: i64 = 0x5049_4446;

/// Which process a pidfd names, as the kernel tells processes apart: pidfs
/// gives each process one inode for its life, never handed to another
/// (Linux 6.9, `fs/pidfs.c`), so two pidfds name the same process exactly
/// where their identities are equal -- whatever process took either's
/// number since, which a comparison of numbers could not tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    device: u64,
    inode: u64,
}

/// The identity of the process `process`, a pidfd, names
/// ([`ProcessIdentity`]).
///
/// # Errors
///
/// [`Errno::OPNOTSUPP`] for a descriptor that is no file of pidfs -- no
/// pidfd, or a pidfd of a kernel before 6.9, whose pidfds share one
/// anonymous inode and so tell no process from another --, and what the
/// kernel answered to `fstatfs(2)` and `fstat(2)`.
pub fn pidfd_identity(process: impl AsFd) -> Result<ProcessIdentity, Errno> {
    if crate::fs::fstatfs(&process)?.f_type != PIDFS_MAGIC {
        return Err(Errno::OPNOTSUPP);
    }
    let status = crate::fs::fstat(&process)?;
    Ok(ProcessIdentity {
        device: status.st_dev,
        inode: status.st_ino,
    })
}

/// `pidfd_getpid(3)`: the ID of the process a pidfd names -- a child
/// [`crate::spawn::pidfd_spawn`] started, whose ID leads the process group
/// it started in its own. The ID names that process until it is reaped;
/// a pidfd does not keep it from being reaped, its parent's wait does.
///
/// # Errors
///
/// What the C library answered: [`Errno::BADF`] for a descriptor that is
/// no pidfd, [`Errno::SRCH`] for a process that has been reaped,
/// `EREMOTE` for one of a PID namespace this one does not hold.
/// [`Errno::INVAL`] for an ID no process has, which it never answers and
/// no `Pid` holds.
pub fn pidfd_getpid(process: impl AsFd) -> Result<Pid, Errno> {
    raw::process::pidfd_pid(process.as_fd()).and_then(|pid| Pid::from_raw(pid).ok_or(Errno::INVAL))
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
/// A wait for an end alone, made by the one wait,
/// `atomos_syscall_process::process::waitid` with `WaitId::Pidfd`, which
/// tells a stop or a continuation too.
///
/// # Errors
///
/// [`Errno::INVAL`] for `options` holding [`WaitIdOptions::STOPPED`] or
/// [`WaitIdOptions::CONTINUED`], before anything is waited for, so that no
/// stop is taken from the child's other waiters. Else what the kernel
/// answered: [`Errno::INTR`] where a signal came first; [`Errno::CHILD`]
/// for a process that is not this one's child, or one already waited for;
/// [`Errno::INVAL`] for a tracer's stop of a child it traces, which the
/// kernel tells a tracer whatever it asked and which no end is: a tracer
/// waits by the one wait, which says it.
pub fn waitid_pidfd(
    process: impl AsFd,
    options: WaitIdOptions,
) -> Result<Option<ChildStatus>, Errno> {
    if options.intersects(WaitIdOptions::STOPPED | WaitIdOptions::CONTINUED) {
        return Err(Errno::INVAL);
    }
    waitid(WaitId::Pidfd(process.as_fd()), options)?
        .map(|waited| ended(waited.status))
        .transpose()
}

/// `waitid(2)` for the child a pidfd names (`P_PIDFD`) with `WSTOPPED`,
/// `WEXITED` and `WNOWAIT`, by the one wait: once it is stopped -- a
/// tracer's stop of a child it traces among them --, the signal that
/// stopped it; `None` where it has ended. Either is left to be waited for
/// again -- an end above all, by [`waitid_pidfd`] -- so that a caller that
/// only looks at a stopped child takes nothing from the one that reaps it.
/// A stopped process runs no instruction of its own until it is continued
/// or killed, so that nothing it does changes what it holds while that is
/// read.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first;
/// [`Errno::CHILD`] for a process that is not this one's child, or one
/// already reaped. [`Errno::INVAL`] for a state the kernel never says to
/// this wait.
pub fn waitid_pidfd_stopped(process: impl AsFd) -> Result<Option<Signal>, Errno> {
    let waited = waitid(
        WaitId::Pidfd(process.as_fd()),
        WaitIdOptions::STOPPED | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    )?;
    stopped(waited.map(|waited| waited.status))
}

/// What a wait for a stop or an end says, from the one wait's status: the
/// signal of a stop; `None` for an end; a continuation, which a wait
/// without `WCONTINUED` is never told of, or no child in a state at all,
/// which a wait without `WNOHANG` never answers, is [`Errno::INVAL`].
fn stopped(status: Option<WaitStatus>) -> Result<Option<Signal>, Errno> {
    match status {
        Some(WaitStatus::Stopped(signal) | WaitStatus::Trapped(signal)) => Ok(Some(signal)),
        Some(WaitStatus::Exited(_) | WaitStatus::Killed(_) | WaitStatus::Dumped(_)) => Ok(None),
        Some(WaitStatus::Continued) | None => Err(Errno::INVAL),
    }
}

/// How a child ended, from the one wait's status: a stop, a tracer's stop
/// or a continuation -- which no end is -- is [`Errno::INVAL`].
const fn ended(status: WaitStatus) -> Result<ChildStatus, Errno> {
    match status {
        WaitStatus::Exited(code) => Ok(ChildStatus::Exited(code)),
        WaitStatus::Killed(signal) => Ok(ChildStatus::Killed(signal)),
        WaitStatus::Dumped(signal) => Ok(ChildStatus::Dumped(signal)),
        WaitStatus::Stopped(_) | WaitStatus::Trapped(_) | WaitStatus::Continued => {
            Err(Errno::INVAL)
        }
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
    raw::thread::prctl(IntegerOption::Dumpable).map(|set| set == 1)
}

/// `prctl(PR_SET_DUMPABLE)`: whether the process may be dumped, and traced
/// by another of its user. Not dumpable, no core of its memory is written,
/// no other process of its user may trace it or read its memory, and its
/// `/proc/<pid>` is root's. Executing a program sets it again. The kernel
/// asks a tracer for `CAP_SYS_PTRACE` in the user namespace the program was
/// executed in, so this holds against its user only where that namespace is
/// the machine's, or one root owns: in a namespace of her own she holds it
/// (`docs/modules/hardening.md`, "Who may trace a process").
///
/// # Errors
///
/// What the kernel answered.
pub fn set_dumpable(dumpable: bool) -> Result<(), Errno> {
    raw::thread::prctl(IntegerOption::SetDumpable(dumpable)).map(drop)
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

/// `execve(2)`: this process becomes the program at `path`, its arguments
/// `arguments`, the first its name, and its environment `environment` --
/// `NAME=value` entries -- and nothing else of this one's: a program that
/// runs another in its place (`env`, `nice`, `nohup`, a shell's `exec`).
/// What it keeps is execve(2)'s: its ID, its descriptors but those marked
/// close-on-exec, its ignored signals and its mask; a caught signal is
/// reset to its default. Returns only where it could not, with why.
#[must_use]
pub fn execve(path: &CStr, arguments: &[&CStr], environment: &[&CStr]) -> Errno {
    raw::process::execve(path, arguments, environment)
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
    use atomos_syscall_process::process::{WaitId, WaitIdOptions, WaitStatus, waitid};
    use atomos_testkit::run::watched;
    use atomos_testkit::timeout::Timeout;

    use super::{
        ChildStatus, Pid, PidfdFlags, Scheduling, SchedulingPolicy, Signal, pidfd_ended,
        pidfd_ended_within, pidfd_of_child, sched_getaffinity, sched_getscheduler,
        sched_setaffinity, sched_setscheduler, set_nice, waitid_pidfd, waitid_pidfd_stopped,
    };
    use crate::signal::SignalSet;
    use crate::spawn::{ProcessGroup, pidfd_spawn};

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

    /// State transition, oracle `pidfd_open(2)`: a child's pidfd, opened
    /// while it runs, is not ready while it runs, and ready once it ended,
    /// reaped or not.
    #[test]
    fn a_child_s_pidfd_says_its_end() {
        let mut child = atomos_testkit::run::command("sleep")
            .arg("600")
            .spawn()
            .expect("sleep runs");
        let process = pidfd_of_child(&child, PidfdFlags::empty()).expect("its pidfd");
        assert_eq!(pidfd_ended(&process), Ok(false));
        child.kill().expect("killed");
        child.wait().expect("reaped");
        assert_eq!(pidfd_ended(&process), Ok(true), "the process it named");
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

    /// `pidfd_getpid`, through its hand-written declaration, names the
    /// process a pidfd was opened for, and refuses a descriptor that is no
    /// pidfd and a process that ended and was waited for.
    ///
    /// Verifies: SC-17, M24.63 (`pidfd_getpid`). Technique: partition --
    /// this process, a child, a file, a child reaped. Oracle:
    /// `pidfd_getpid(3)` and the IDs `getpid(2)` and the start answered.
    #[test]
    fn a_pidfd_names_the_process_it_was_opened_for() {
        let ours = super::getpid().expect("our ID");
        let ourselves = super::pidfd_open(ours, PidfdFlags::empty()).expect("ours");
        assert_eq!(super::pidfd_getpid(&ourselves), Ok(ours));
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("opened");
        assert_eq!(super::pidfd_getpid(&process), Ok(pid));
        let directory = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::create(directory.path().join("file")).expect("made");
        assert_eq!(super::pidfd_getpid(&file), Err(Errno::BADF));
        super::pidfd_send_signal(&process, Signal::KILL).expect("killed");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
        assert_eq!(super::pidfd_getpid(&process), Err(Errno::SRCH));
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
        let exited = pidfd_spawn(
            c"/bin/sh",
            &[c"sh", c"-c", c"exit 7"],
            &[],
            &[],
            ProcessGroup::Inherited,
            SignalSet::empty(),
        )
        .expect("started");
        assert_eq!(
            waitid_pidfd(&exited, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Exited(7)))
        );
        // Waited for once: it is no child any more.
        assert_eq!(
            waitid_pidfd(&exited, WaitIdOptions::EXITED),
            Err(Errno::CHILD)
        );
        let waiting = pidfd_spawn(
            c"/bin/sleep",
            &[c"sleep", c"60"],
            &[],
            &[],
            ProcessGroup::Inherited,
            SignalSet::empty(),
        )
        .expect("started");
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

    /// Verifies: REQ-SYSCALL-85, REQ-SYSCALL-122. Technique: state
    /// transition -- a child stopped, looked at, asked for its end, killed;
    /// a child that ends without stopping. Oracle: wait(2).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "pidfd_spawn, whose children this test waits for (ci/owners.tsv)"
    )]
    fn a_stopped_child_is_seen_by_its_pidfd_and_left_for_its_reaper() {
        let stopping = pidfd_spawn(
            c"/bin/sh",
            &[c"sh", c"-c", c"kill -STOP $$"],
            &[],
            &[],
            ProcessGroup::Inherited,
            SignalSet::empty(),
        )
        .expect("started");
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
        // A wait for an end asked for a stop too is refused before it takes
        // the stop, which is said again after it.
        let refused = [WaitIdOptions::STOPPED, WaitIdOptions::CONTINUED]
            .map(|asked| waitid_pidfd(&stopping, WaitIdOptions::EXITED | asked));
        let kept = waitid_pidfd_stopped(&stopping);
        super::pidfd_send_signal(&stopping, Signal::KILL).expect("killed");
        assert_eq!(said, [Ok(Some(Signal::STOP)); 2]);
        assert_eq!(running, Ok(None));
        assert_eq!(refused, [Err(Errno::INVAL); 2]);
        assert_eq!(kept, Ok(Some(Signal::STOP)));
        assert_eq!(
            waitid_pidfd(&stopping, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
        // A child that ends without stopping: said as no stop, and its end
        // is still its reaper's to take.
        let ending = pidfd_spawn(
            c"/bin/sh",
            &[c"sh", c"-c", c"exit 5"],
            &[],
            &[],
            ProcessGroup::Inherited,
            SignalSet::empty(),
        )
        .expect("started");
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

    /// Verifies: REQ-SYSCALL-122. Technique: equivalence partition over
    /// every status the one wait says. Oracle: wait(2).
    #[test]
    fn a_wait_for_a_stop_says_the_stop_s_signal_an_end_as_none_and_nothing_else() {
        use linux_raw_sys::general as kernel;
        let stop = Signal::from_raw(libc::SIGTSTP);
        assert_eq!(
            super::stopped(Some(WaitStatus::Stopped(stop))),
            Ok(Some(stop))
        );
        // A tracer's stop is a stop too, as the one wait says it.
        let trap = Signal::from_raw(libc::SIGTRAP);
        assert_eq!(
            super::stopped(Some(WaitStatus::Trapped(trap))),
            Ok(Some(trap))
        );
        for end in [
            WaitStatus::Exited(9),
            WaitStatus::Killed(Signal::KILL),
            WaitStatus::Dumped(Signal::KILL),
        ] {
            assert_eq!(super::stopped(Some(end)), Ok(None), "{end:?}");
        }
        // Neither is asked for: a continuation needs `WCONTINUED`, no state
        // at all `WNOHANG`.
        assert_eq!(
            super::stopped(Some(WaitStatus::Continued)),
            Err(Errno::INVAL)
        );
        assert_eq!(super::stopped(None), Err(Errno::INVAL));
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

    /// Verifies: REQ-SYSCALL-122. Technique: equivalence partition over
    /// every status the one wait says. Oracle: wait(2).
    #[test]
    fn a_wait_s_status_says_how_a_child_ended_and_a_stop_is_no_end() {
        // Every end the kernel says, without a dump needing to be written:
        // where a child is dumped is the machine's, its limit and its
        // `core_pattern`, not the test's.
        assert_eq!(
            super::ended(WaitStatus::Exited(3)),
            Ok(ChildStatus::Exited(3))
        );
        assert_eq!(
            super::ended(WaitStatus::Killed(Signal::KILL)),
            Ok(ChildStatus::Killed(Signal::KILL))
        );
        let quit = Signal::from_raw(libc::SIGQUIT);
        assert_eq!(
            super::ended(WaitStatus::Dumped(quit)),
            Ok(ChildStatus::Dumped(quit))
        );
        for no_end in [
            WaitStatus::Stopped(Signal::STOP),
            WaitStatus::Trapped(Signal::from_raw(libc::SIGTRAP)),
            WaitStatus::Continued,
        ] {
            assert_eq!(super::ended(no_end), Err(Errno::INVAL), "{no_end:?}");
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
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

    /// Verifies: one process, one identity, by pidfs's inode (Linux 6.9).
    /// Technique: equivalence classes -- two pidfds of one process, of two
    /// processes, of one that ended and was reaped, and a descriptor that
    /// is no pidfd. Oracle: `pidfd_open(2)`'s NOTES and `fs/pidfs.c`: an
    /// inode per process for its life.
    #[test]
    fn two_pidfds_of_one_process_are_one_identity_and_of_two_are_two() {
        let ours = || super::pidfd_open(super::getpid().expect("ours"), PidfdFlags::empty());
        let (first, second) = (ours().expect("a pidfd"), ours().expect("another"));
        assert_eq!(
            super::pidfd_identity(&first),
            super::pidfd_identity(&second)
        );
        let mut child = atomos_testkit::run::command("sleep")
            .arg("30")
            .spawn()
            .expect("a child");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let theirs = super::pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
        let identity = super::pidfd_identity(&theirs).expect("its identity");
        assert_ne!(Ok(identity), super::pidfd_identity(&first));
        child.kill().expect("killed");
        child.wait().expect("reaped");
        // Reaped, its number free for another: the pidfd still names it,
        // and only it.
        assert_eq!(super::pidfd_identity(&theirs), Ok(identity));
        // A file of another file system is no pidfd.
        let file = tempfile::tempfile().expect("a file");
        assert_eq!(super::pidfd_identity(&file), Err(Errno::OPNOTSUPP));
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
        // A running thread's end, waited for: the bound passes, nothing
        // said -- and not before the bound, as the clock says.
        let short = std::time::Duration::from_millis(20);
        let asked = std::time::Instant::now();
        assert_eq!(pidfd_ended_within(&descriptor, short), Ok(false));
        assert!(asked.elapsed() >= short, "{:?}", asked.elapsed());
        end.send(()).expect("ended");
        thread.join().expect("joined");
        // Joined once it left its code; the kernel says it ended a moment
        // later, and that moment ends the wait.
        assert_eq!(
            pidfd_ended_within(&descriptor, Timeout::Answer.duration()),
            Ok(true),
            "the end is said"
        );
        // Said again, at once, however long the wait was to be: a bound no
        // clock counts is no bound, and an end said ends it.
        assert_eq!(pidfd_ended(&descriptor), Ok(true));
        assert_eq!(
            pidfd_ended_within(&descriptor, std::time::Duration::MAX),
            Ok(true)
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
}
