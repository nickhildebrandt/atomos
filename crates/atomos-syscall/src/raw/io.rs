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
/// on `exec`, at the lowest free number from `lowest` on -- never one that
/// is open, so the copy is owned once.
pub(crate) fn dup(file: BorrowedFd<'_>, lowest: libc::c_int) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2, SC-5; the lowest number the copy may take is an
    // integer, which the kernel refuses where it is negative or past the
    // process's limit, and the kernel takes a free one.
    owned(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, lowest) })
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

/// Every descriptor above the standard streams closed (`close_range(2)`)
/// but the child's report, which [`super::process::forked`] keeps at
/// [`super::process::REPORT_FROM`] or above: a test's child made as bare as
/// a service systemd just started, so that the numbers it puts descriptors
/// at, all below the report's, are known.
#[cfg(test)]
pub(crate) fn close_above_standard_streams() {
    let report = super::process::child_s_report();
    for (first, last) in [(3, report - 1), (report + 1, libc::c_uint::MAX)] {
        // SAFETY: SC-2 -- in a forked child, whose descriptors above 2 but
        // its report belong to values of the parent's other threads, which
        // the child never runs or drops; closing them is the test's setup.
        let closed = unsafe { libc::close_range(first, last, 0) };
        assert_eq!(closed, 0, "close_range: {}", Errno::last());
    }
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
// SAFETY: SC-7 -- a declaration, no unsafe operation: it makes every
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

    use atomos_syscall_process::Errno;

    use super::{Written, ioctl_written};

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
