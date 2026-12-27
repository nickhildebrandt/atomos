// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/process`) by
// Dan Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! A process's own calls: the signals it sends and notes, the children it
//! waits for, the parent whose end it hears, and its mask of permissions.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use super::{checked, checked_long, owned_long, zeroed};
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
/// first signal it takes; none told where there is none.
pub(crate) fn tell_noted_to(told_to: Option<std::os::fd::BorrowedFd<'static>>) {
    use std::os::fd::AsRawFd;
    let told_to = told_to.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    TOLD_TO.store(told_to, Ordering::SeqCst);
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

/// `pidfd_send_signal(2)`, through `syscall(2)`, with no `siginfo`.
pub(crate) fn pidfd_send_signal(process: BorrowedFd<'_>, signal: i32) -> Result<(), Errno> {
    // SAFETY: SC-2; the `siginfo` pointer is null, which the call takes
    // as "as kill(2) would send it", and the flags are none.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    })
    .map(drop)
}

/// What `waitid(2)` said of a child: its ID -- nought where it has not
/// ended and `WNOHANG` was asked -- how it ended (`CLD_*`) and its status:
/// the code it exited with, or the signal that ended it.
pub(crate) struct Waited {
    /// `si_pid`.
    pub(crate) pid: i32,
    /// `si_code`.
    pub(crate) code: i32,
    /// `si_status`.
    pub(crate) status: i32,
}

/// `waitid(2)` for the child a pidfd names (`P_PIDFD`).
pub(crate) fn waitid_pidfd(process: BorrowedFd<'_>, options: i32) -> Result<Waited, Errno> {
    let mut information: libc::siginfo_t = zeroed();
    let id = libc::id_t::try_from(process.as_raw_fd()).map_err(|_| Errno::BADF)?;
    // SAFETY: SC-2 for the pidfd; SC-4 -- a `siginfo_t` the call writes,
    // all zero before, so that its ID is nought where no child was waited.
    checked(unsafe { libc::waitid(libc::P_PIDFD, id, &raw mut information, options) })?;
    // SAFETY: SC-4 -- the call succeeded, so the union holds the child's
    // fields `SIGCHLD` carries, or noughts where none ended; integers,
    // valid for any bits.
    let (pid, status) = unsafe { (information.si_pid(), information.si_status()) };
    Ok(Waited {
        pid,
        code: information.si_code,
        status,
    })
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

/// The handler of [`interrupt_on`]: it does nothing, which a handler may.
/// Its one effect is the kernel's: a call it interrupts that waits -- a
/// `flock(2)` among them -- ends with `EINTR`, as no `SA_RESTART` asks it
/// made again.
extern "C" fn interrupting(_signal: libc::c_int) {}

/// `sigaction(2)`: `signal` caught by [`interrupting`], the calls it
/// interrupts ended with `EINTR`, never restarted (no `SA_RESTART`), no
/// other signal blocked while it runs.
pub(crate) fn interrupt_on(signal: i32) -> Result<(), Errno> {
    let mut action = zeroed::<libc::sigaction>();
    action.sa_sigaction = interrupting as extern "C" fn(libc::c_int) as libc::sighandler_t;
    action.sa_mask = sigemptyset();
    action.sa_flags = 0;
    // SAFETY: SC-4, the action ours and borrowed for the call, the old one
    // not asked for, a null pointer the call takes; the handler is a plain
    // `extern "C" fn` that does nothing, which is async-signal-safe. A
    // number that is no signal, or one that cannot be caught, fails with
    // EINVAL and changes nothing.
    checked(unsafe { libc::sigaction(signal, &raw const action, std::ptr::null_mut()) }).map(drop)
}

/// `pthread_sigmask(3)`: the calling thread's mask changed by `how` with
/// the set of `signal` alone; the mask before, to be set again. It
/// returns its error number rather than setting `errno`.
pub(crate) fn thread_mask(how: i32, signal: i32) -> Result<libc::sigset_t, Errno> {
    let mut set = sigemptyset();
    // SAFETY: SC-4 -- the set `sigemptyset` initialised, ours; the C
    // library refuses a number that is no signal.
    checked(unsafe { libc::sigaddset(&raw mut set, signal) })?;
    let mut before = sigemptyset();
    // SAFETY: SC-4 -- the set the call reads and the one it writes the mask
    // before into, both ours and borrowed for the call.
    answered(unsafe { libc::pthread_sigmask(how, &raw const set, &raw mut before) })?;
    Ok(before)
}

/// `pthread_sigmask(3)` with `SIG_SETMASK`: the calling thread's mask set
/// to `mask`, one [`thread_mask`] answered.
pub(crate) fn set_thread_mask(mask: &libc::sigset_t) -> Result<(), Errno> {
    // SAFETY: SC-4 -- an initialised set the call reads; the mask before
    // not asked for, a null pointer the call takes.
    answered(unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, mask, std::ptr::null_mut()) })
}

/// What a call that answers its error number itself -- `pthread_sigmask(3)`
/// -- answered: none for zero, that number else.
fn answered(number: libc::c_int) -> Result<(), Errno> {
    (number == 0)
        .then_some(())
        .ok_or_else(|| Errno::from_raw_os_error(number))
}

/// A POSIX timer of the calling thread's: `timer_create(2)` on `clock`,
/// whose expiry sends `signal` to this thread alone (`SIGEV_THREAD_ID`,
/// the thread named by `gettid(2)`), never to another of the process's.
/// Deleted by [`timer_delete`].
pub(crate) fn thread_timer(clock: libc::clockid_t, signal: i32) -> Result<libc::timer_t, Errno> {
    // SAFETY: SC-16 -- it takes nothing and cannot fail.
    let thread = unsafe { libc::gettid() };
    let mut event = zeroed::<libc::sigevent>();
    event.sigev_notify = libc::SIGEV_THREAD_ID;
    event.sigev_signo = signal;
    event.sigev_notify_thread_id = thread;
    let mut timer: libc::timer_t = std::ptr::null_mut();
    // SAFETY: SC-4 -- the event ours, borrowed for the call, which reads
    // it; the timer's ID the call writes into ours, read only after it
    // succeeded. The ID names a timer of the kernel's, no memory of ours.
    checked(unsafe { libc::timer_create(clock, &raw mut event, &raw mut timer) })?;
    Ok(timer)
}

/// `timer_settime(2)`: `timer` armed to expire `after` from now, and then
/// every `every`; the setting before not asked for.
pub(crate) fn timer_settime(
    timer: libc::timer_t,
    after: libc::timespec,
    every: libc::timespec,
) -> Result<(), Errno> {
    let armed = libc::itimerspec {
        it_interval: every,
        it_value: after,
    };
    // SAFETY: SC-4 -- the setting ours, borrowed for the call, which reads
    // it; the setting before not asked for, a null pointer the call takes.
    // `timer` is an ID [`thread_timer`] answered: one the kernel does not
    // know it refuses with EINVAL.
    checked(unsafe { libc::timer_settime(timer, 0, &raw const armed, std::ptr::null_mut()) })
        .map(drop)
}

/// `timer_delete(2)`: `timer` disarmed and gone; a signal it sent before
/// is still delivered.
pub(crate) fn timer_delete(timer: libc::timer_t) -> Result<(), Errno> {
    // SAFETY: SC-16 -- an ID of the kernel's timers, no memory of ours; one
    // it does not know it refuses with EINVAL.
    checked(unsafe { libc::timer_delete(timer) }).map(drop)
}
