// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/fds.rs`; the message catalogue's look-up and
//! every other platform's code cut; its names, errors, documentation and tests
//! by atomos's rules.

use std::{
    ffi::CStr,
    fs::File,
    io,
    mem::ManuallyDrop,
    ops::{Deref, DerefMut},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::prelude::*,
    },
};

use atomos_aosh_util::perror;
use atomos_aosh_widestring::wcs2zstring;
use libc::{F_GETFD, F_GETFL, F_SETFD, F_SETFL, FD_CLOEXEC, O_NONBLOCK, c_int};
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag};

use crate::{flog::flog, prelude::*, signal::signal_check_cancel, wutil::perror_nix};

/// The warning written when a pipe cannot be made: the start of the message every caller that
/// makes a pipe writes before the system's reason.
pub const PIPE_ERROR: &wstr = L!("An error occurred while setting up pipe");

/// The first "high fd", which is considered outside the range of valid user-specified redirections
/// (like >&5).
pub const FIRST_HIGH_FD: RawFd = 10;

/// A sentinel value indicating no timeout.
pub const NO_TIMEOUT: u64 = u64::MAX;

/// Helper type returned from `make_autoclose_pipes`.
#[derive(Debug)]
pub struct AutoClosePipes {
    /// Read end of the pipe.
    pub read: OwnedFd,

    /// Write end of the pipe.
    pub write: OwnedFd,
}

/// Construct a pair of connected pipes, set to close-on-exec.
///
/// # Errors
///
/// The system's error where the pipe cannot be made or moved out of the user range (the
/// descriptors exhausted); a warning and the reason are printed first.
pub fn make_autoclose_pipes() -> Result<AutoClosePipes, Errno> {
    let pipes = match nix::unistd::pipe2(OFlag::O_CLOEXEC) {
        Ok(pipes) => pipes,
        Err(error) => {
            flog!(warning, PIPE_ERROR);
            perror("pipe2");
            return Err(error);
        }
    };

    let readp = pipes.0;
    let writep = pipes.1;

    // Ensure our fds are out of the user range.
    let readp = heightenise_fd(readp, true)?;
    let writep = heightenise_fd(writep, true)?;

    Ok(AutoClosePipes {
        read: readp,
        write: writep,
    })
}

/// If the given fd is in the "user range", move it to a new fd in the "high range".
/// zsh calls this `movefd()`.
/// `input_has_cloexec` describes whether the input has CLOEXEC already set, so we can avoid
/// setting it again.
/// Return the fd, which always has CLOEXEC set.
///
/// # Errors
///
/// The system's error where no descriptor in the high range can be had; the reason is printed,
/// and the input fd closed.
pub fn heightenise_fd(fd: OwnedFd, input_has_cloexec: bool) -> Result<OwnedFd, Errno> {
    let raw_fd = fd.as_raw_fd();

    if raw_fd >= FIRST_HIGH_FD {
        if !input_has_cloexec {
            // fish goes on with the descriptor as it is where the flag cannot be set.
            _ = set_cloexec(raw_fd, true);
        }
        return Ok(fd);
    }

    // Here we are asking the kernel to give us a cloexec fd.
    let newfd =
        nix::fcntl::fcntl(&fd, FcntlArg::F_DUPFD_CLOEXEC(FIRST_HIGH_FD)).inspect_err(|&error| {
            perror_nix("fcntl", error);
        })?;

    Ok(unsafe { OwnedFd::from_raw_fd(newfd) })
}

/// Sets CLOEXEC on a given fd according to the value of `should_set`.
/// Returns 0 on success, and -1 or the failed `fcntl()`'s result where the flags could not be
/// read or written.
#[must_use]
pub fn set_cloexec(fd: RawFd, should_set: bool /* = true */) -> c_int {
    // Note we don't want to overwrite existing flags like O_NONBLOCK which may be set. So fetch the
    // existing flags and modify them.
    let flags = unsafe { libc::fcntl(fd, F_GETFD, 0) };
    if flags < 0 {
        return -1;
    }
    let mut new_flags = flags;
    if should_set {
        new_flags |= FD_CLOEXEC;
    } else {
        new_flags &= !FD_CLOEXEC;
    }
    if flags == new_flags {
        0
    } else {
        unsafe { libc::fcntl(fd, F_SETFD, new_flags) }
    }
}

/// Wide character version of `open()` that also sets the close-on-exec flag (atomically when
/// possible).
///
/// # Errors
///
/// As [`open_cloexec`].
pub fn wopen_cloexec(
    pathname: &wstr,
    flags: OFlag,
    mode: nix::sys::stat::Mode,
) -> Result<File, Errno> {
    open_cloexec(wcs2zstring(pathname).as_c_str(), flags, mode)
}

/// Narrow versions of `wopen_cloexec()`.
///
/// # Errors
///
/// The system's error where the file cannot be opened or its descriptor moved out of the user
/// range; an interruption by a cancelling signal ends the retries with `EINTR`.
pub fn open_cloexec(path: &CStr, flags: OFlag, mode: nix::sys::stat::Mode) -> Result<File, Errno> {
    // Port note: the C++ version of this function had a fallback for platforms where
    // O_CLOEXEC is not supported, using fcntl. In 2023, this is no longer needed.
    // We retry this in case of signals,
    // if we get EINTR and it's not a SIGINT, we continue.
    // If it is that's our cancel signal, so we abort.
    loop {
        let ret = nix::fcntl::open(path, flags | OFlag::O_CLOEXEC, mode);
        let ret = ret.and_then(|fd| heightenise_fd(fd, true)).map(File::from);
        match ret {
            Ok(file) => {
                return Ok(file);
            }
            Err(error) => {
                if error != Errno::EINTR || signal_check_cancel() != 0 {
                    return ret;
                }
            }
        }
    }
}

/// POSIX specifies an open option `O_SEARCH` for opening directories for later
/// `fchdir` or `openat`, not for `readdir`. The read permission is not checked,
/// and the x permission is checked on opening. Linux does not have it; `O_PATH` has
/// nearly the same semantics: we can use the fd for openat / fchdir, with only requiring
/// x permission on the directory.
pub const BEST_O_SEARCH: OFlag = OFlag::from_bits_truncate(libc::O_PATH);

/// Wide character version of `open_dir()` that also sets the close-on-exec flag (atomically when
/// possible).
///
/// # Errors
///
/// As [`open_dir`].
pub fn wopen_dir(pathname: &wstr, flags: OFlag) -> Result<OwnedFd, Errno> {
    open_dir(wcs2zstring(pathname).as_c_str(), flags)
}

/// Narrow version of `wopen_dir()`.
///
/// # Errors
///
/// As [`open_cloexec`], and `ENOTDIR` where the path names no directory.
pub fn open_dir(path: &CStr, flags: OFlag) -> Result<OwnedFd, Errno> {
    let mode = nix::sys::stat::Mode::empty();
    open_cloexec(path, flags | OFlag::O_DIRECTORY, mode).map(OwnedFd::from)
}

/// Close a file descriptor `fd`, retrying on EINTR.
///
/// # Panics
///
/// If `fd` is negative: only an open descriptor is closed.
pub fn exec_close(fd: RawFd) {
    assert!(fd >= 0, "Invalid fd");
    while unsafe { libc::close(fd) } == -1 {
        if Errno::last() != Errno::EINTR {
            perror("close");
            break;
        }
    }
}

/// Mark an fd as nonblocking
///
/// # Errors
///
/// The system's error where the descriptor's flags cannot be written.
pub fn make_fd_nonblocking(fd: RawFd) -> Result<(), io::Error> {
    let flags = unsafe { libc::fcntl(fd, F_GETFL, 0) };
    let nonblocking = (flags & O_NONBLOCK) == O_NONBLOCK;
    if !nonblocking && unsafe { libc::fcntl(fd, F_SETFL, flags | O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Mark an fd as blocking
///
/// # Errors
///
/// The system's error where the descriptor's flags cannot be written.
pub fn make_fd_blocking(fd: RawFd) -> Result<(), io::Error> {
    let flags = unsafe { libc::fcntl(fd, F_GETFL, 0) };
    let nonblocking = (flags & O_NONBLOCK) == O_NONBLOCK;
    if nonblocking && unsafe { libc::fcntl(fd, F_SETFL, flags & !O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A helper type for a File that does not close on drop.
/// Note the underlying file is never dropped; this is equivalent to `mem::forget`.
#[derive(Debug)]
pub struct BorrowedFdFile(ManuallyDrop<File>);

impl Deref for BorrowedFdFile {
    type Target = File;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for BorrowedFdFile {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl FromRawFd for BorrowedFdFile {
    // Note this does NOT take ownership.
    unsafe fn from_raw_fd(fd: RawFd) -> Self {
        Self(ManuallyDrop::new(unsafe { File::from_raw_fd(fd) }))
    }
}

impl AsRawFd for BorrowedFdFile {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl IntoRawFd for BorrowedFdFile {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        ManuallyDrop::into_inner(self.0).into_raw_fd()
    }
}

impl BorrowedFdFile {
    /// Return a `BorrowedFdFile` from stdin.
    #[must_use]
    pub fn stdin() -> Self {
        unsafe { Self::from_raw_fd(libc::STDIN_FILENO) }
    }
}

impl Clone for BorrowedFdFile {
    // BorrowedFdFile may be cloned: this just shares the borrowed fd.
    // It does NOT duplicate the underlying fd.
    fn clone(&self) -> Self {
        // Safety: just re-borrow the same fd.
        unsafe { Self::from_raw_fd(self.as_raw_fd()) }
    }
}

impl std::io::Read for BorrowedFdFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.deref_mut().read(buffer)
    }
    fn read_vectored(&mut self, buffers: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        self.deref_mut().read_vectored(buffers)
    }
    fn read_to_end(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        self.deref_mut().read_to_end(buffer)
    }
    fn read_to_string(&mut self, buffer: &mut String) -> io::Result<usize> {
        self.deref_mut().read_to_string(buffer)
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    use libc::FD_CLOEXEC;

    use super::{BorrowedFdFile, FIRST_HIGH_FD, make_autoclose_pipes};
    use crate::tests::prelude::*;

    #[test]
    fn each_pipe_end_is_close_on_exec_and_above_the_user_range() {
        let _serial = serial();
        test_init();
        // Here we just test that each pipe has CLOEXEC set and is in the high range.
        // Note pipe creation may fail due to fd exhaustion; don't fail in that case.
        let mut pipes = vec![];
        for _i in 0..10 {
            if let Ok(pipe) = make_autoclose_pipes() {
                pipes.push(pipe);
            }
        }
        for pipe in pipes {
            for fd in [&pipe.read, &pipe.write] {
                assert!(fd.as_raw_fd() >= FIRST_HIGH_FD);
                let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).unwrap();
                assert_ne!(flags & FD_CLOEXEC, 0);
            }
        }
    }

    #[test]
    fn a_borrowed_file_leaves_its_descriptor_open_when_dropped() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd = file.as_raw_fd();
        let borrowed = unsafe { BorrowedFdFile::from_raw_fd(fd) };
        #[expect(
            clippy::drop_non_drop,
            reason = "dropping the borrowed file is the act under test: it must not close the descriptor"
        )]
        drop(borrowed);
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD, 0) };
        assert!(flags >= 0);
        drop(file);
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD, 0) };
        assert!(flags < 0);
    }
}
