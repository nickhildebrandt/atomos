// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/process/syscalls.rs`,
//! `src/process/prctl.rs`; the signals noted, `wait4` and `close_range` are
//! atomos's own.
//!
//! A process's own calls: the signals it sends and notes, the children it
//! waits for, the parent whose end it hears, its limits and its mask of
//! permissions.

use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use super::{checked, owned_long, zeroed};
use crate::Errno;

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

/// `waitid(2)`: the child of `kind` and `id` that ended, by its ID; `None`
/// where `WNOHANG` found none yet.
pub(crate) fn waitid(kind: libc::idtype_t, id: u32, options: i32) -> Result<Option<i32>, Errno> {
    let mut information: libc::siginfo_t = zeroed();
    // SAFETY: SC-4 -- a `siginfo_t` the call writes, read below only after
    // it succeeded.
    checked(unsafe { libc::waitid(kind, id, &raw mut information, options) })?;
    // SAFETY: SC-4 -- the call succeeded, so it wrote the child's ID, or
    // left the nought `WNOHANG` finds no child by, which the zeroed value
    // holds.
    let pid = unsafe { information.si_pid() };
    Ok((pid != 0).then_some(pid))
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

/// `command`'s program placed, before it runs, in the control group whose
/// `cgroup.procs` is open as `procs`: in the child, between its fork and its
/// exec, `0` -- the writing process itself (cgroup-v2.rst, "cgroup.procs")
/// -- written there, so that it is in the group before it runs an
/// instruction of its own and before anything it starts is born, as
/// `clone3(2)`'s `CLONE_INTO_CGROUP` places a child. The descriptor is
/// close-on-exec, so the program never holds it. A write the kernel refuses
/// fails the start with the kernel's error.
pub(crate) fn placed(command: &mut std::process::Command, procs: OwnedFd) {
    use std::os::unix::process::CommandExt as _;
    let procs = std::fs::File::from(procs);
    // SAFETY: SC-16 and `pre_exec`'s own contract -- the closure runs in
    // the child between `fork(2)` and `execve(2)`, where only calls
    // signal-safety(7) names async-signal-safe may be made: it makes one,
    // `write(2)` of one byte of a static string on the descriptor `procs`,
    // which the closure owns for as long as the command lives, and reads
    // `errno` where it failed; it allocates nothing and takes no lock.
    unsafe {
        command.pre_exec(move || {
            use std::io::Write as _;
            match (&procs).write(b"0") {
                Ok(1) => Ok(()),
                Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
                Err(error) => Err(error),
            }
        });
    }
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
