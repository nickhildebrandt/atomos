// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/process/syscalls.rs`,
//! `src/process/prctl.rs`; the signals noted, a signal's disposition set and
//! read, `raise`, `wait4` and `close_range` are atomos's own.
//!
//! A process's own calls: its process group, the signals it sends, raises,
//! notes and ignores, the children it waits for, the parent whose end it
//! hears, its limits and its mask of permissions.

use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use super::{checked, owned_long, zeroed};
use crate::Errno;
use crate::process::SignalAction;

/// `kill(2)`: a process by its ID, or a group by the negated ID.
pub(crate) fn kill(target: i32, signal: i32) -> Result<(), Errno> {
    // SAFETY: SC-16 -- integers only; the signal goes to another process,
    // or to this one, whose handlers the standard library and the caller
    // own.
    checked(unsafe { libc::kill(target, signal) }).map(drop)
}

/// `sigemptyset(3)`: a set of signals with none in it. atomos's own, as
/// the handler after it is: rustix makes signals' calls only under its
/// unstable `runtime` feature.
pub(crate) fn sigemptyset() -> libc::sigset_t {
    let mut set = zeroed::<libc::sigset_t>();
    // SAFETY: SC-4, a `sigset_t` of our own, borrowed for the call, which
    // cannot fail on a valid pointer.
    unsafe { libc::sigemptyset(&raw mut set) };
    set
}

/// The number of the signal [`noted`] last took; nought before any.
pub(crate) static NOTED: AtomicI32 = AtomicI32::new(0);

/// How many signals [`noted`] has taken.
pub(crate) static TIMES_NOTED: AtomicU64 = AtomicU64::new(0);

/// The writing end of the pipe [`noted`] tells of the first signal it
/// takes, a descriptor's number; nought-less, `-1`, before one is laid
/// ([`tell_noted_to`]).
static TOLD_TO: AtomicI32 = AtomicI32::new(-1);

/// Whether [`noted`] has told [`TOLD_TO`]: it writes one byte, once, so
/// that its write never finds the pipe full.
static TOLD: AtomicBool = AtomicBool::new(false);

/// The handler of [`note_signal`]: the signal's number stored and counted,
/// and the first signal it takes told by one byte written to [`TOLD_TO`]
/// where a pipe is laid -- atomic operations and `write(2)`, which
/// signal-safety(7) lists, all a handler may make.
extern "C" fn noted(signal: libc::c_int) {
    NOTED.store(signal, Ordering::SeqCst);
    TIMES_NOTED.fetch_add(1, Ordering::SeqCst);
    let told_to = TOLD_TO.load(Ordering::SeqCst);
    if told_to >= 0 && !TOLD.swap(true, Ordering::SeqCst) {
        let byte = [1_u8];
        // SAFETY: SC-3 -- one byte of our own, borrowed for the call, its
        // length told; the descriptor is the writing end of a pipe this
        // process keeps open for the rest of its life ([`tell_noted_to`]),
        // which nothing closes, and an empty pipe takes one byte without
        // blocking. What it answers changes nothing: the signal is noted
        // above.
        let _ = unsafe { libc::write(told_to, byte.as_ptr().cast(), 1) };
    }
}

/// The pipe's writing end `told_to` -- open for the rest of the process's
/// life, as its `'static` borrow says -- made the one [`noted`] tells of the
/// first signal it takes.
pub(crate) fn tell_noted_to(told_to: std::os::fd::BorrowedFd<'static>) {
    use std::os::fd::AsRawFd as _;
    TOLD_TO.store(told_to.as_raw_fd(), Ordering::SeqCst);
}

/// `pidfd_open(2)`, through `syscall(2)`.
pub(crate) fn pidfd_open(pid: i32, flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16 -- integers only; SC-5 for what it returns.
    owned_long(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, flags) })
}

/// `sigaction(2)`: `signal` caught by [`noted`], the calls it interrupts
/// restarted (`SA_RESTART`), no other signal blocked while it runs.
pub(crate) fn note_signal(signal: i32) -> Result<(), Errno> {
    let mut action = zeroed::<libc::sigaction>();
    action.sa_sigaction = noted as extern "C" fn(libc::c_int) as libc::sighandler_t;
    action.sa_mask = sigemptyset();
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: SC-4, the action ours and borrowed for the call, the old one
    // not asked for, a null pointer the call takes; the handler is a plain
    // `extern "C" fn` that only stores into and adds to atomics, which is
    // async-signal-safe. A number that is no signal, or one that cannot be
    // caught, fails with EINVAL and changes nothing.
    checked(unsafe { libc::sigaction(signal, &raw const action, std::ptr::null_mut()) }).map(drop)
}

/// What `waitid(2)` said of a child: its ID -- nought where none was in a
/// state asked and `WNOHANG` was -- what became of it (`CLD_*`) and its
/// status: the code it exited with, or the signal that ended, stopped or
/// continued it.
pub(crate) struct Waited {
    /// `si_pid`.
    pub(crate) pid: i32,
    /// `si_code`.
    pub(crate) code: i32,
    /// `si_status`.
    pub(crate) status: i32,
}

/// `waitid(2)`: the child of `kind` and `id` in a state `options` asks.
/// For `P_PIDFD`, `id` is a pidfd the caller borrows for the call.
pub(crate) fn waitid(kind: libc::idtype_t, id: u32, options: i32) -> Result<Waited, Errno> {
    let mut information: libc::siginfo_t = zeroed();
    // SAFETY: SC-2 for a pidfd `P_PIDFD` names, which the caller's
    // `BorrowedFd` holds open; SC-4 -- a `siginfo_t` the call writes, read
    // below only after it succeeded.
    checked(unsafe { libc::waitid(kind, id, &raw mut information, options) })?;
    // SAFETY: SC-4 -- the call succeeded, so it wrote the child's fields
    // `SIGCHLD` carries, or left the noughts `WNOHANG` finds no child by,
    // which the zeroed value holds: its ID an integer, valid for any bits.
    let pid = unsafe { information.si_pid() };
    // SAFETY: SC-4 -- as its ID, the child's status.
    let status = unsafe { information.si_status() };
    Ok(Waited {
        pid,
        code: information.si_code,
        status,
    })
}

/// `setpgid(2)`: the process `pid` put in the group `group`, nought for
/// this one and for a group it leads.
pub(crate) fn setpgid(pid: libc::pid_t, group: libc::pid_t) -> Result<(), Errno> {
    // SAFETY: SC-16 -- integers only; the kernel looks both up.
    checked(unsafe { libc::setpgid(pid, group) }).map(drop)
}

/// `getpgid(2)`: the group of the process `pid`, nought for this one.
pub(crate) fn getpgid(pid: libc::pid_t) -> Result<libc::pid_t, Errno> {
    // SAFETY: SC-16 -- an integer; the kernel looks it up.
    checked(unsafe { libc::getpgid(pid) })
}

/// `getpgrp(2)`: this process's group.
pub(crate) fn getpgrp() -> libc::pid_t {
    // SAFETY: SC-16 -- no argument; it cannot fail.
    unsafe { libc::getpgrp() }
}

/// `sigaction(2)` of `signal`: its action set to the default or to be
/// ignored, as `action` says; the handler it had before, as an integer.
pub(crate) fn set_signal_action(
    signal: i32,
    action: SignalAction,
) -> Result<libc::sighandler_t, Errno> {
    let mut new = zeroed::<libc::sigaction>();
    new.sa_sigaction = match action {
        SignalAction::Default => libc::SIG_DFL,
        SignalAction::Ignore => libc::SIG_IGN,
    };
    new.sa_mask = sigemptyset();
    let mut old = zeroed::<libc::sigaction>();
    // SAFETY: SC-4, both actions ours and borrowed for the call, the old one
    // read only after it succeeded; the new handler is `SIG_DFL` or
    // `SIG_IGN`, constants that are no function, so that no code of the
    // process runs for the signal. A number that is no signal, or one whose
    // action cannot be changed, fails with EINVAL and changes nothing.
    checked(unsafe { libc::sigaction(signal, &raw const new, &raw mut old) })?;
    Ok(old.sa_sigaction)
}

/// `sigaction(2)` of `signal` asked alone, the new action null: the
/// handler it has, as an integer.
pub(crate) fn signal_action(signal: i32) -> Result<libc::sighandler_t, Errno> {
    let mut old = zeroed::<libc::sigaction>();
    // SAFETY: SC-4, the old action ours, borrowed for the call and read only
    // after it succeeded; the new one a null pointer, which the call takes
    // as "change nothing".
    checked(unsafe { libc::sigaction(signal, std::ptr::null(), &raw mut old) })?;
    Ok(old.sa_sigaction)
}

/// `raise(3)`: `signal` sent to the calling thread.
pub(crate) fn raise(signal: i32) -> Result<(), Errno> {
    // SAFETY: SC-16 -- an integer; no memory of ours is handed over. What
    // the signal then does is its disposition's, as any signal's that comes
    // from outside the process.
    checked(unsafe { libc::raise(signal) }).map(drop)
}

/// `wait4(2)`: the child `pid` waited for to its end and reaped; its wait
/// status, and the `rusage` the kernel wrote for it.
pub(crate) fn wait4(pid: i32) -> Result<(i32, libc::rusage), Errno> {
    let mut status: libc::c_int = 0;
    let mut usage: libc::rusage = zeroed();
    // SAFETY: SC-4 -- an `int` and a `rusage` of our own, borrowed for the
    // call, read below only after it succeeded.
    checked(unsafe { libc::wait4(pid, &raw mut status, 0, &raw mut usage) })?;
    Ok((status, usage))
}

/// `close_range(2)` with `CLOSE_RANGE_CLOEXEC`: every descriptor from
/// `first` on marked to close at the next `execve`, none closed now.
pub(crate) fn close_range_on_exec(first: u32) -> Result<(), Errno> {
    let flags = libc::c_int::try_from(libc::CLOSE_RANGE_CLOEXEC).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-16 -- integers only; with `CLOSE_RANGE_CLOEXEC` it closes
    // no descriptor, it sets their flags.
    checked(unsafe { libc::close_range(first, libc::c_uint::MAX, flags) }).map(drop)
}

/// `umask(2)`.
pub(crate) fn umask(mask: u32) -> u32 {
    // SAFETY: SC-16 -- an integer; it cannot fail.
    unsafe { libc::umask(mask) }
}

/// `prlimit(2)`: a limit read, and set where `new` is given.
pub(crate) fn prlimit(
    pid: i32,
    resource: libc::__rlimit_resource_t,
    new: Option<&libc::rlimit64>,
) -> Result<libc::rlimit64, Errno> {
    let mut old: libc::rlimit64 = zeroed();
    let new = new.map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: SC-4 -- the new limit is a borrowed `rlimit64` or null, which
    // the call takes as "read only"; the old one is written and read only
    // after the call succeeded.
    checked(unsafe { libc::prlimit64(pid, resource, new, &raw mut old) })?;
    Ok(old)
}

/// `prctl(PR_SET_CHILD_SUBREAPER)`: whether this process takes in the
/// orphans among its descendants.
pub(crate) fn set_child_subreaper(set: bool) -> Result<(), Errno> {
    // SAFETY: SC-16 -- integers only, the option's fixed argument and the
    // three it ignores nought; it changes this process's attribute alone.
    checked(unsafe {
        libc::prctl(
            libc::PR_SET_CHILD_SUBREAPER,
            libc::c_ulong::from(set),
            0_u64,
            0_u64,
            0_u64,
        )
    })
    .map(drop)
}

/// `prctl(PR_SET_PDEATHSIG)`: the signal this process is sent when the
/// thread that started it ends, nought for none.
pub(crate) fn set_parent_death_signal(signal: i32) -> Result<(), Errno> {
    let signal = libc::c_ulong::try_from(signal).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-16 -- integers only, the option's one argument and the
    // three it ignores nought; it changes this process's attribute alone.
    checked(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal, 0_u64, 0_u64, 0_u64) }).map(drop)
}

/// `prctl(PR_GET_PDEATHSIG)`: the signal the end of the thread that
/// started this process sends it, nought for none.
pub(crate) fn parent_death_signal() -> Result<libc::c_int, Errno> {
    let mut signal: libc::c_int = 0;
    // SAFETY: SC-4 -- the kernel writes one `int` through the pointer, to a
    // local that outlives the call.
    checked(unsafe { libc::prctl(libc::PR_GET_PDEATHSIG, &raw mut signal, 0_u64, 0_u64, 0_u64) })?;
    Ok(signal)
}
