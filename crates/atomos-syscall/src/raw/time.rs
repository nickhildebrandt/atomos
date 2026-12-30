// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/time`) by Dan
// Gohman and the rustix contributors, under the MIT licence or the Apache License 2.0
// (ATTRIBUTION.md).

//! The clocks and the timers on a descriptor.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, owned, zeroed};

/// `clock_gettime(2)`, through glibc's vDSO.
pub(crate) fn clock_gettime(clock: libc::clockid_t) -> Result<libc::timespec, Errno> {
    let mut now: libc::timespec = zeroed();
    // SAFETY: SC-4 -- a `timespec` the call writes.
    checked(unsafe { libc::clock_gettime(clock, &raw mut now) })?;
    Ok(now)
}

/// `clock_settime(2)`.
pub(crate) fn clock_settime(clock: libc::clockid_t, time: &libc::timespec) -> Result<(), Errno> {
    // SAFETY: SC-4 -- the borrowed `timespec` the call reads.
    checked(unsafe { libc::clock_settime(clock, time) }).map(drop)
}

/// `timerfd_create(2)`.
pub(crate) fn timerfd_create(clock: libc::clockid_t, flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16; SC-5 for what it returns.
    owned(unsafe { libc::timerfd_create(clock, flags) })
}

/// `timerfd_settime(2)`, the setting before not asked for.
pub(crate) fn timerfd_settime(
    timer: BorrowedFd<'_>,
    flags: i32,
    setting: &libc::itimerspec,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- the borrowed setting the call reads; the old
    // one's pointer is null, which the call takes as "not asked for".
    checked(unsafe {
        libc::timerfd_settime(timer.as_raw_fd(), flags, setting, std::ptr::null_mut())
    })
    .map(drop)
}

/// A `struct timex` all zero, which writes nothing (SC-4): what a call of
/// [`clock_adjtime`] is made with before its fields are set.
pub(crate) fn timex() -> libc::timex {
    zeroed()
}

/// `clock_adjtime(2)` of a clock: the clock's state as the call returns it
/// (`TIME_*`), the record read and written in place.
pub(crate) fn clock_adjtime(
    clock: libc::clockid_t,
    timex: &mut libc::timex,
) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-4 -- a `struct timex`, borrowed for the call, which the
    // kernel reads the fields `modes` names from and writes whole.
    checked(unsafe { libc::clock_adjtime(clock, timex) })
}
