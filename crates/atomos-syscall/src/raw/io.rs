// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/io`) by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! A descriptor's own calls: reading, duplicating, its flags.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use super::{checked, counted, owned};
use crate::Errno;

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
