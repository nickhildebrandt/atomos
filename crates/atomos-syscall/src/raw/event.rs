// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/event`) by Dan
// Gohman and the rustix contributors, under the MIT licence or the Apache License 2.0
// (ATTRIBUTION.md).

//! Waiting for descriptors: poll(2) and epoll(7).

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, owned};

/// `ppoll(2)`, with no signal mask: `None` waits for as long as it takes.
pub(crate) fn ppoll(
    descriptors: &mut [libc::pollfd],
    timeout: Option<&libc::timespec>,
) -> Result<usize, Errno> {
    let timeout = timeout.map_or(std::ptr::null(), std::ptr::from_ref);
    let count = libc::nfds_t::try_from(descriptors.len()).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-3 and SC-4 -- the slice of `pollfd`s the call reads and
    // writes the answers into, and its length; each descriptor in it is
    // borrowed for the slice's life by `event::PollFd` (SC-2). The timeout
    // is a borrowed `timespec` or null, and the signal mask is null, which
    // the call takes as "unchanged".
    let ready = checked(unsafe {
        libc::ppoll(descriptors.as_mut_ptr(), count, timeout, std::ptr::null())
    })?;
    Ok(usize::try_from(ready).unwrap_or(0).min(descriptors.len()))
}

/// `eventfd(2)`, the kernel's `eventfd2`.
pub(crate) fn eventfd(initial: u32, flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16; SC-5 for what it returns.
    owned(unsafe { libc::eventfd(initial, flags) })
}

/// `epoll_create1(2)`.
pub(crate) fn epoll_create1(flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16; SC-5 for what it returns.
    owned(unsafe { libc::epoll_create1(flags) })
}

/// `epoll_ctl(2)`: `event` for `EPOLL_CTL_ADD` and `EPOLL_CTL_MOD`, `None`
/// -- a null pointer, which the kernel reads nothing from -- for
/// `EPOLL_CTL_DEL`.
pub(crate) fn epoll_ctl(
    epoll: BorrowedFd<'_>,
    operation: i32,
    file: BorrowedFd<'_>,
    event: Option<&mut libc::epoll_event>,
) -> Result<(), Errno> {
    let event = event.map_or(std::ptr::null_mut(), std::ptr::from_mut);
    // SAFETY: SC-2 for both descriptors; SC-4 -- a borrowed `epoll_event`
    // the kernel reads, or null for a deletion, which reads none.
    checked(unsafe { libc::epoll_ctl(epoll.as_raw_fd(), operation, file.as_raw_fd(), event) })
        .map(drop)
}

/// `epoll_pwait2(2)`, with no signal mask: `None` waits for as long as it
/// takes. How many events it wrote, at the front of `events`.
pub(crate) fn epoll_pwait2(
    epoll: BorrowedFd<'_>,
    events: &mut [libc::epoll_event],
    timeout: Option<&libc::timespec>,
) -> Result<usize, Errno> {
    let timeout = timeout.map_or(std::ptr::null(), std::ptr::from_ref);
    let room = libc::c_int::try_from(events.len()).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-2; SC-3 -- the slice of `epoll_event`s the kernel writes
    // the events into, and its length; SC-4 -- the borrowed timeout, or
    // null; the signal mask is null, which the call takes as "unchanged".
    let told = checked(unsafe {
        libc::epoll_pwait2(
            epoll.as_raw_fd(),
            events.as_mut_ptr(),
            room,
            timeout,
            std::ptr::null(),
        )
    })?;
    Ok(usize::try_from(told).unwrap_or(0).min(events.len()))
}
