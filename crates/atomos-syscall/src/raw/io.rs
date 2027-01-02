// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/io/syscalls.rs`; the descriptors taken
//! by their numbers and the typed ioctl are atomos's own.
//!
//! A descriptor's own calls: reading -- at its own offset or at one given
//! --, duplicating, its flags.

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

/// `pread(2)` into `buffer`, from `offset`; the descriptor's own offset
/// stays.
pub(crate) fn pread(file: BorrowedFd<'_>, buffer: &mut [u8], offset: i64) -> Result<usize, Errno> {
    let (pointer, length) = (buffer.as_mut_ptr().cast(), buffer.len());
    // SAFETY: SC-2; SC-3 -- the buffer and its length; SC-16 for the
    // offset, an integer the kernel checks.
    let read = counted(unsafe { libc::pread64(file.as_raw_fd(), pointer, length, offset) })?;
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
    // command changes nothing.
    checked(unsafe { libc::fcntl(number, libc::F_GETFD) })
}

/// `fcntl(F_SETFD)` of a descriptor number no Rust value holds: its own
/// flags set to `flags`.
pub(crate) fn fcntl_setfd_number(number: libc::c_int, flags: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-16 -- integers, which the kernel looks up in the process's
    // table and answers `EBADF` for where nothing is open; the command
    // changes the descriptor's own flags alone, and writes no memory.
    checked(unsafe { libc::fcntl(number, libc::F_SETFD, flags) }).map(drop)
}

/// `fcntl(F_DUPFD_CLOEXEC)` of a descriptor number no Rust value holds: a
/// new descriptor of the same open file, closed on `exec`.
pub(crate) fn dup_number(number: libc::c_int) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16 -- integers, which the kernel looks up in the process's
    // table and answers `EBADF` for where nothing is open; the command
    // changes nothing of the number's; SC-5 for the copy it returns.
    owned(unsafe { libc::fcntl(number, libc::F_DUPFD_CLOEXEC, 0) })
}

/// A descriptor the process was handed at its start, owned.
pub(crate) fn inherited(number: libc::c_int) -> OwnedFd {
    // SAFETY: SC-11, SC-21 -- `io::take_inherited` checked, on the
    // process's one thread, that the environment names `number`, that it is
    // open and not close-on-exec, and that the record of the program's
    // start holds it on the file it is open on, and made its close-on-exec
    // copy; it owns each number once, to close it, and once a process.
    unsafe { OwnedFd::from_raw_fd(number) }
}

/// `variable` removed from the process's environment.
pub(crate) fn remove_environment(variable: &str) {
    // SAFETY: SC-20 -- `io::take_inherited`, the one caller, read
    // `/proc/self/status` right before and found one thread, the calling
    // one, which starts none before this returns: no other code of the
    // process reads or writes the environment while it changes.
    unsafe { std::env::remove_var(variable) };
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

/// The address of `offset` for a call that reads and writes it back, or
/// null for one that is to use and move the descriptor's own offset.
fn offset_pointer(offset: Option<&mut i64>) -> *mut i64 {
    offset.map_or(std::ptr::null_mut(), std::ptr::from_mut)
}

/// `splice(2)`: up to `length` bytes moved from `from` to `to`, one of
/// them a pipe, each at its offset or, where it has none, its own.
pub(crate) fn splice(
    from: BorrowedFd<'_>,
    from_offset: Option<&mut i64>,
    to: BorrowedFd<'_>,
    to_offset: Option<&mut i64>,
    length: usize,
    flags: u32,
) -> Result<usize, Errno> {
    let (from_offset, to_offset) = (offset_pointer(from_offset), offset_pointer(to_offset));
    // SAFETY: SC-2 for both descriptors; SC-4 for each offset, a valid,
    // exclusive `loff_t` of ours for the whole call, which the kernel reads
    // and writes back and keeps no pointer to, or null, which the call
    // reads as "the descriptor's own offset" and never dereferences; SC-16
    // for the length and the flags, integers the kernel checks.
    counted(unsafe {
        libc::splice(
            from.as_raw_fd(),
            from_offset,
            to.as_raw_fd(),
            to_offset,
            length,
            flags,
        )
    })
}

/// `tee(2)`: up to `length` bytes of the pipe `from` copied into the pipe
/// `to`, none taken out of `from`.
pub(crate) fn tee(
    from: BorrowedFd<'_>,
    to: BorrowedFd<'_>,
    length: usize,
    flags: u32,
) -> Result<usize, Errno> {
    // SAFETY: SC-2 for both descriptors; SC-16 for the length and the
    // flags, integers the kernel checks.
    counted(unsafe { libc::tee(from.as_raw_fd(), to.as_raw_fd(), length, flags) })
}

/// `sendfile(2)`: up to `count` bytes of `from`, at `offset` or, where
/// none is given, at its own offset, written to `to`.
pub(crate) fn sendfile(
    to: BorrowedFd<'_>,
    from: BorrowedFd<'_>,
    offset: Option<&mut i64>,
    count: usize,
) -> Result<usize, Errno> {
    let offset = offset_pointer(offset);
    // SAFETY: SC-2 for both descriptors; SC-4 for the offset, a valid,
    // exclusive `off64_t` of ours for the whole call, which the kernel
    // reads and writes back and keeps no pointer to, or null, which the
    // call reads as "the descriptor's own offset" and never dereferences;
    // SC-16 for the count, an integer.
    counted(unsafe { libc::sendfile64(to.as_raw_fd(), from.as_raw_fd(), offset, count) })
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
