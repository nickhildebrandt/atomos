// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/io`) by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! A descriptor's own calls: reading, duplicating, its flags.

use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, counted, owned};

/// `read(2)` into `buffer`.
pub(crate) fn read(file: BorrowedFd<'_>, buffer: &mut [u8]) -> Result<usize, Errno> {
    let (pointer, length) = (buffer.as_mut_ptr().cast(), buffer.len());
    // SAFETY: SC-2; SC-3 -- the buffer and its length.
    let read = counted(unsafe { libc::read(file.as_raw_fd(), pointer, length) })?;
    Ok(read.min(length))
}

/// `fcntl(F_DUPFD_CLOEXEC)`: a new descriptor of the same open file, closed
/// on `exec`.
pub(crate) fn dup(file: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2, SC-5; the lowest number the copy may take is an
    // integer.
    owned(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })
}

/// `fcntl(F_GETFD)`: the descriptor's own flags.
pub(crate) fn fcntl_getfd(file: BorrowedFd<'_>) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-2; the command takes no argument and writes no memory.
    checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) })
}

/// `fcntl(F_SETFD)`: the descriptor's own flags set to `flags`.
pub(crate) fn fcntl_setfd(file: BorrowedFd<'_>, flags: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2; the command writes no memory and changes the flags of
    // the descriptor borrowed alone.
    checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, flags) }).map(drop)
}

/// `fcntl(F_GETFD)` of a descriptor number no Rust value holds: its own
/// flags, or [`Errno::BADF`] where the number is no open descriptor.
pub(crate) fn fcntl_getfd_number(number: libc::c_int) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-16 -- an integer, which the kernel looks up in the
    // process's table and answers `EBADF` for where nothing is open; the
    // command writes no memory and changes nothing.
    checked(unsafe { libc::fcntl(number, libc::F_GETFD) })
}

/// `fcntl(F_SETFD)` of a descriptor number no Rust value holds: its own
/// flags set to `flags`.
pub(crate) fn fcntl_setfd_number(number: libc::c_int, flags: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-16 -- integers, which the kernel looks up in the process's
    // table and answers `EBADF` for where nothing is open; the command
    // writes no memory and changes the flags of the number alone.
    checked(unsafe { libc::fcntl(number, libc::F_SETFD, flags) }).map(drop)
}

/// A descriptor systemd handed the service at its start, owned.
pub(crate) fn inherited(number: libc::c_int) -> OwnedFd {
    // SAFETY: SC-11 -- `io::take_inherited` and `io::take_inherited_number`
    // checked `number` open and not close-on-exec, so no descriptor this
    // crate or the standard library made, and marked it close-on-exec under
    // one lock before owning it, so that no second call takes it; owned
    // here once.
    unsafe { OwnedFd::from_raw_fd(number) }
}

/// A copy of `file` at `number`, not closed on `exec`: a descriptor as
/// systemd hands one to a service, made in a test's child.
#[cfg(test)]
pub(crate) fn place_inherited(file: BorrowedFd<'_>, number: libc::c_int) {
    // SAFETY: SC-2 for `file`; `number` is one the forked child's test
    // chose above its standard streams, which no `OwnedFd` of the child
    // holds -- `take_inherited` owning it is the test.
    let placed = unsafe { libc::dup2(file.as_raw_fd(), number) };
    assert_eq!(placed, number, "dup2: {}", Errno::last());
}

/// Every descriptor above the standard streams closed (`close_range(2)`):
/// a test's child made as bare as a service systemd just started, so that
/// the numbers it puts descriptors at are known.
#[cfg(test)]
pub(crate) fn close_above_standard_streams() {
    // SAFETY: SC-2 -- in a forked child, whose descriptors above 2 belong
    // to values of the parent's other threads, which the child never runs
    // or drops; closing them is the test's setup.
    let closed = unsafe { libc::close_range(3, libc::c_uint::MAX, 0) };
    assert_eq!(closed, 0, "close_range: {}", Errno::last());
}

/// `dup2(2)` of `file` onto one of the three standard streams.
pub(crate) fn dup2_standard(file: BorrowedFd<'_>, stream: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2 -- `file` is borrowed for the call, and `stream` is 0,
    // 1 or 2, which `io::as_standard_streams` alone replaces: it owns the
    // file it copies, keeps it where its number is the stream's, and is for
    // a process whose 0 to 2 no other `OwnedFd` owns.
    checked(unsafe { libc::dup2(file.as_raw_fd(), stream) }).map(drop)
}

/// The three standard streams closed: the state PID 1 can start in, made
/// in a test's child.
#[cfg(test)]
pub(crate) fn close_standard_streams() {
    for stream in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: SC-2 -- 0 to 2 are the process's standard streams, which
        // no `OwnedFd` of the forked child owns; closing them is the test.
        unsafe { libc::close(stream) };
    }
}
