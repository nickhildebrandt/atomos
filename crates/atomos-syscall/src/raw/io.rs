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

/// `fcntl(F_SETFD)`: the descriptor's own flags set.
pub(crate) fn fcntl_setfd(file: BorrowedFd<'_>, flags: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2; the command takes an integer and writes no memory.
    checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, flags) }).map(drop)
}

/// A value an `ioctl(2)` request is defined with a pointer to, which the
/// kernel fills in -- reading it first, for some -- and that request: the
/// only requests [`ioctl_written`] makes (SC-7).
///
/// # Safety
///
/// An implementation promises that [`Self::REQUEST`] is defined with a
/// pointer to `Self` and writes no more than a `Self`, nor anything a
/// `Self` holds a pointer to.
// SAFETY: a declaration, no unsafe operation: it makes every
// implementation an `unsafe impl` that answers for the promise above.
pub(crate) unsafe trait Written: Copy {
    /// The request.
    const REQUEST: libc::Ioctl;
}

/// `ioctl(2)` of `T`'s request with `value`, and the value as the kernel
/// left it.
pub(crate) fn ioctl_written<T: Written>(file: BorrowedFd<'_>, mut value: T) -> Result<T, Errno> {
    // SAFETY: SC-2; SC-7 -- `Written` is an unsafe trait whose every
    // implementation answers that `T::REQUEST` is defined with a pointer to
    // a `T` the kernel writes no more than; the pointer is to this frame's
    // own `T`, for the call alone, and the value is handed back only after
    // the call succeeded (SC-4).
    checked(unsafe { libc::ioctl(file.as_raw_fd(), T::REQUEST, &raw mut value) })?;
    Ok(value)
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

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    use super::{Written, ioctl_written};
    use crate::Errno;

    /// `FIONREAD`'s answer, the bytes waiting to be read: the tests'
    /// request, which any pipe answers, where only a PTP clock answers the
    /// requests the crate makes with [`ioctl_written`]; the value is handed
    /// back the same way for every one.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(transparent)]
    struct Waiting(libc::c_int);

    // SAFETY: SC-7 -- `FIONREAD` is defined with a pointer to an `int`,
    // which the kernel writes whole and no more; `Waiting` is one `int`.
    unsafe impl Written for Waiting {
        const REQUEST: libc::Ioctl = libc::FIONREAD;
    }

    #[test]
    fn a_value_a_request_writes_is_handed_back_as_the_kernel_left_it() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        assert_eq!(ioctl_written(reader.as_fd(), Waiting(-1)), Ok(Waiting(0)));
        writer.write_all(b"seven b").expect("written");
        assert_eq!(ioctl_written(reader.as_fd(), Waiting(-1)), Ok(Waiting(7)));
        // A descriptor that is no pipe refuses it.
        let file = std::fs::File::open("/dev/null").expect("opened");
        assert_eq!(ioctl_written(file.as_fd(), Waiting(-1)), Err(Errno::NOTTY));
    }
}
