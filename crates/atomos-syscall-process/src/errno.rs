// SPDX-License-Identifier: Apache-2.0
//
// The type follows rustix 1.1.6's `io::Errno` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! The error number a call failed with, errno(3).

use std::io;

/// The error number a system call failed with, as errno(3) names it.
///
/// Its constants are errno(3)'s names without the leading `E`; one is here
/// when a caller or this crate tells it apart from the others. It becomes a
/// [`std::io::Error`] by `From`, which keeps the number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", io::Error::from_raw_os_error(self.0))]
pub struct Errno(i32);

impl Errno {
    /// `EACCES`: permission denied.
    pub const ACCESS: Self = Self(libc::EACCES);
    /// `EAGAIN`: nothing now; try again.
    pub const AGAIN: Self = Self(libc::EAGAIN);
    /// `EBADF`: not an open descriptor, or not open for this.
    pub const BADF: Self = Self(libc::EBADF);
    /// `EBUSY`: the resource is in use.
    pub const BUSY: Self = Self(libc::EBUSY);
    /// `ECANCELED`: what was waited for was called off -- a timer's wall
    /// clock set.
    pub const CANCELED: Self = Self(libc::ECANCELED);
    /// `ECHILD`: no child of this process to wait for -- not one, or one
    /// already waited for.
    pub const CHILD: Self = Self(libc::ECHILD);
    /// `ECONNABORTED`: a connection ended before it was accepted.
    pub const CONNABORTED: Self = Self(libc::ECONNABORTED);
    /// `ECONNREFUSED`: nobody receives at the address -- a datagram
    /// socket's peer closed, said to the first send after -- or, for the
    /// kernel's audit, a request from outside the first user namespace.
    pub const CONNREFUSED: Self = Self(libc::ECONNREFUSED);
    /// `ECONNRESET`: the other end closed the connection with what was
    /// sent to it unread.
    pub const CONNRESET: Self = Self(libc::ECONNRESET);
    /// `EEXIST`: the name is taken.
    pub const EXIST: Self = Self(libc::EEXIST);
    /// `EINPROGRESS`: a connection begun on a socket that does not wait,
    /// whose end its error says once it is writable.
    pub const INPROGRESS: Self = Self(libc::EINPROGRESS);
    /// `EINTR`: a signal interrupted the call.
    pub const INTR: Self = Self(libc::EINTR);
    /// `EINVAL`: an argument the call does not take.
    pub const INVAL: Self = Self(libc::EINVAL);
    /// `EIO`: the device failed.
    pub const IO: Self = Self(libc::EIO);
    /// `EISDIR`: a directory where a file was to be opened for writing or
    /// made -- a name that ends in a slash, given to `O_CREAT` -- or a flag
    /// an old kernel does not know.
    pub const ISDIR: Self = Self(libc::EISDIR);
    /// `ELOOP`: a symbolic link where none was to be followed, or too many.
    pub const LOOP: Self = Self(libc::ELOOP);
    /// `EMFILE`: the process has as many descriptors open as it may.
    pub const MFILE: Self = Self(libc::EMFILE);
    /// `ENAMETOOLONG`: a name longer than the call takes.
    pub const NAMETOOLONG: Self = Self(libc::ENAMETOOLONG);
    /// `ENETDOWN`: the card is down.
    pub const NETDOWN: Self = Self(libc::ENETDOWN);
    /// `ENFILE`: the system has as many files open as it may.
    pub const NFILE: Self = Self(libc::ENFILE);
    /// `ENOBUFS`: the kernel's buffer for the socket ran over.
    pub const NOBUFS: Self = Self(libc::ENOBUFS);
    /// `ENODATA`: no such extended attribute.
    pub const NODATA: Self = Self(libc::ENODATA);
    /// `ENODEV`: no such device.
    pub const NODEV: Self = Self(libc::ENODEV);
    /// `ENOENT`: no such file or directory.
    pub const NOENT: Self = Self(libc::ENOENT);
    /// `ENOMEM`: the kernel has no memory for it.
    pub const NOMEM: Self = Self(libc::ENOMEM);
    /// `ENOSPC`: no space left; for a mode set or a page flip, a
    /// framebuffer smaller than the mode.
    pub const NOSPC: Self = Self(libc::ENOSPC);
    /// `ENOSYS`: the kernel has no such call.
    pub const NOSYS: Self = Self(libc::ENOSYS);
    /// `ENOTCONN`: the socket is not connected -- a datagram socket whose
    /// peer closed, to every send after the first.
    pub const NOTCONN: Self = Self(libc::ENOTCONN);
    /// `ENOTDIR`: not a directory.
    pub const NOTDIR: Self = Self(libc::ENOTDIR);
    /// `ENOTEMPTY`: the directory is not empty.
    pub const NOTEMPTY: Self = Self(libc::ENOTEMPTY);
    /// `ENOTSOCK`: the descriptor is no socket.
    pub const NOTSOCK: Self = Self(libc::ENOTSOCK);
    /// `ENOTTY`: a request the file is not a device for.
    pub const NOTTY: Self = Self(libc::ENOTTY);
    /// `ENXIO`: no such device or address; past the last data, for a seek.
    pub const NXIO: Self = Self(libc::ENXIO);
    /// `EOPNOTSUPP`: not supported here.
    pub const OPNOTSUPP: Self = Self(libc::EOPNOTSUPP);
    /// `EOVERFLOW`: a value too large for its place -- a USB device's
    /// packet longer than the buffer of its transfer.
    pub const OVERFLOW: Self = Self(libc::EOVERFLOW);
    /// `EPERM`: the operation is not permitted.
    pub const PERM: Self = Self(libc::EPERM);
    /// `EPROTO`: the protocol failed -- a connection broken before it was
    /// accepted.
    pub const PROTO: Self = Self(libc::EPROTO);
    /// `EPIPE`: the other end of a pipe or a socket is gone.
    pub const PIPE: Self = Self(libc::EPIPE);
    /// `ERANGE`: a buffer too small for the answer.
    pub const RANGE: Self = Self(libc::ERANGE);
    /// `ESHUTDOWN`: the endpoint is shut down -- a USB host controller
    /// that died under a transfer.
    pub const SHUTDOWN: Self = Self(libc::ESHUTDOWN);
    /// `ESRCH`: no such process.
    pub const SRCH: Self = Self(libc::ESRCH);
    /// `ETIMEDOUT`: what was waited for did not come in time.
    pub const TIMEDOUT: Self = Self(libc::ETIMEDOUT);
    /// `ETOOMANYREFS`: a descriptor's send refused while its sender's user
    /// has more descriptors in flight than the sender may open.
    pub const TOOMANYREFS: Self = Self(libc::ETOOMANYREFS);
    /// `EXDEV`: across file systems.
    pub const XDEV: Self = Self(libc::EXDEV);

    /// The number itself.
    #[must_use]
    pub const fn raw_os_error(self) -> i32 {
        self.0
    }

    /// The error of a number.
    #[must_use]
    pub const fn from_raw_os_error(number: i32) -> Self {
        Self(number)
    }

    /// The error number an I/O error carries, if it carries one.
    #[must_use]
    pub fn from_io_error(error: &io::Error) -> Option<Self> {
        error.raw_os_error().map(Self)
    }

    /// The kind of I/O error the number is.
    #[must_use]
    pub fn kind(self) -> io::ErrorKind {
        io::Error::from(self).kind()
    }

    /// Whether the number says a directory that is not empty, as a call
    /// that replaces or removes one answers -- `rename(2)` onto it,
    /// `rmdir(2)`, `unlinkat(2)` with `AT_REMOVEDIR`: `EEXIST` or
    /// `ENOTEMPTY`, POSIX.1-2017 allowing either for `rename(2)` and
    /// `rmdir(2)` alike (XFS answers a rename the first, ext4 and tmpfs the
    /// second). The one rule every caller reads it by, so that none takes
    /// one number for the refusal and the other for a failure.
    #[must_use]
    pub fn is_directory_not_empty(self) -> bool {
        NOT_EMPTY.contains(&self)
    }

    /// Whether `error` says a directory that is not empty: its number read
    /// as [`Errno::is_directory_not_empty`] reads it, and never where it
    /// carries none. [`io::ErrorKind::DirectoryNotEmpty`] is not asked: the
    /// standard library gives it to `ENOTEMPTY` alone.
    #[must_use]
    pub fn says_directory_not_empty(error: &io::Error) -> bool {
        Self::from_io_error(error).is_some_and(Self::is_directory_not_empty)
    }

    /// The number the last call of this thread set, read right after the
    /// call returned its failure: by this crate's raw module and by
    /// atomos-syscall's, the one way either reads it.
    #[must_use]
    pub fn last() -> Self {
        Self(
            io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        )
    }
}

/// The numbers a call that replaces or removes a directory that is not
/// empty fails with: `rename(2)` and `rmdir(2)` in POSIX.1-2017 name both,
/// and a file system answers either.
const NOT_EMPTY: [Errno; 2] = [Errno::EXIST, Errno::NOTEMPTY];

impl From<Errno> for io::Error {
    fn from(errno: Errno) -> Self {
        io::Error::from_raw_os_error(errno.0)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::Errno;

    #[test]
    fn an_errno_is_said_as_the_c_library_says_it_and_keeps_its_number() {
        assert_eq!(
            Errno::NOENT.to_string(),
            io::Error::from_raw_os_error(libc::ENOENT).to_string()
        );
        let error = io::Error::from(Errno::ACCESS);
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
        assert_eq!(Errno::from_io_error(&error), Some(Errno::ACCESS));
        assert_eq!(Errno::from_io_error(&io::Error::other("no number")), None);
        assert_eq!(Errno::ACCESS.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(Errno::from_raw_os_error(libc::EBUSY), Errno::BUSY);
        assert_eq!(Errno::BUSY.raw_os_error(), libc::EBUSY);
    }

    #[test]
    fn a_directory_not_empty_is_read_from_either_number_and_from_no_other() {
        // rename(2) and rmdir(2) of a directory that is not empty fail with
        // EEXIST or ENOTEMPTY, POSIX allowing either: both say it, and so
        // does an I/O error that carries either.
        for said in [Errno::EXIST, Errno::NOTEMPTY] {
            assert!(said.is_directory_not_empty(), "{said}");
            assert!(
                Errno::says_directory_not_empty(&io::Error::from(said)),
                "{said}"
            );
        }
        // Every other number, to the kernel's largest (`MAX_ERRNO`, 4095),
        // says something else.
        for number in (1..4096).filter(|&n| n != libc::EEXIST && n != libc::ENOTEMPTY) {
            let other = Errno::from_raw_os_error(number);
            assert!(!other.is_directory_not_empty(), "{other}");
            assert!(
                !Errno::says_directory_not_empty(&io::Error::from(other)),
                "{other}"
            );
        }
        // An error that carries no number says nothing of a directory, the
        // standard library's kind for ENOTEMPTY alone included.
        for unnumbered in [
            io::Error::from(io::ErrorKind::DirectoryNotEmpty),
            io::Error::from(io::ErrorKind::AlreadyExists),
            io::Error::other("no number"),
        ] {
            assert!(
                !Errno::says_directory_not_empty(&unnumbered),
                "{unnumbered}"
            );
        }
    }

    #[test]
    fn every_constant_is_the_kernel_s_number_for_it() {
        use linux_raw_sys::errno as kernel;
        for (ours, theirs) in [
            (Errno::ACCESS, kernel::EACCES),
            (Errno::AGAIN, kernel::EAGAIN),
            (Errno::BADF, kernel::EBADF),
            (Errno::BUSY, kernel::EBUSY),
            (Errno::CANCELED, kernel::ECANCELED),
            (Errno::CHILD, kernel::ECHILD),
            (Errno::CONNABORTED, kernel::ECONNABORTED),
            (Errno::CONNREFUSED, kernel::ECONNREFUSED),
            (Errno::CONNRESET, kernel::ECONNRESET),
            (Errno::IO, kernel::EIO),
            (Errno::EXIST, kernel::EEXIST),
            (Errno::INTR, kernel::EINTR),
            (Errno::INVAL, kernel::EINVAL),
            (Errno::ISDIR, kernel::EISDIR),
            (Errno::LOOP, kernel::ELOOP),
            (Errno::MFILE, kernel::EMFILE),
            (Errno::NAMETOOLONG, kernel::ENAMETOOLONG),
            (Errno::NFILE, kernel::ENFILE),
            (Errno::ISDIR, kernel::EISDIR),
            (Errno::NOBUFS, kernel::ENOBUFS),
            (Errno::NODATA, kernel::ENODATA),
            (Errno::NETDOWN, kernel::ENETDOWN),
            (Errno::NODEV, kernel::ENODEV),
            (Errno::NOENT, kernel::ENOENT),
            (Errno::NOMEM, kernel::ENOMEM),
            (Errno::NOSPC, kernel::ENOSPC),
            (Errno::NOSYS, kernel::ENOSYS),
            (Errno::NOTCONN, kernel::ENOTCONN),
            (Errno::NOTDIR, kernel::ENOTDIR),
            (Errno::NOTEMPTY, kernel::ENOTEMPTY),
            (Errno::NOTSOCK, kernel::ENOTSOCK),
            (Errno::NOTTY, kernel::ENOTTY),
            (Errno::NXIO, kernel::ENXIO),
            (Errno::OPNOTSUPP, kernel::EOPNOTSUPP),
            (Errno::OVERFLOW, kernel::EOVERFLOW),
            (Errno::PERM, kernel::EPERM),
            (Errno::PROTO, kernel::EPROTO),
            (Errno::PIPE, kernel::EPIPE),
            (Errno::RANGE, kernel::ERANGE),
            (Errno::SHUTDOWN, kernel::ESHUTDOWN),
            (Errno::SRCH, kernel::ESRCH),
            (Errno::TIMEDOUT, kernel::ETIMEDOUT),
            (Errno::TOOMANYREFS, kernel::ETOOMANYREFS),
            (Errno::XDEV, kernel::EXDEV),
        ] {
            assert_eq!(
                u32::try_from(ours.raw_os_error()).expect("positive"),
                theirs,
                "{ours}"
            );
        }
    }

    #[test]
    fn the_last_errno_is_the_one_the_failed_call_set() {
        // A call that fails sets the thread's number, and `last` reads it
        // -- the C library's own call, which nothing runs after: the
        // standard library's `metadata` was used here once, and after the
        // first of its failures in a process it asks the kernel whether
        // `statx` is there, with null pointers, which leaves EFAULT behind
        // in the thread that met it -- this test's, whenever it was the
        // first, as it is in every run of one thread (the flake hunt,
        // 2026-12-21).
        // Here the signal 0 asked of a process ID beyond the kernel's
        // largest, which no process holds.
        let failed = crate::raw::process::kill(i32::MAX, 0);
        assert_eq!(failed, Err(Errno::SRCH));
        assert_eq!(Errno::last(), Errno::SRCH);
    }
}
