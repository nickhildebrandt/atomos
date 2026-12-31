// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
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
        fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::prelude::*,
    },
};

use atomos_aosh_widestring::wcs2zstring;
use atomos_syscall::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl};
use atomos_syscall::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use atomos_syscall_process::Errno;
use libc::{F_GETFL, F_SETFL, O_NONBLOCK};
use nix::fcntl::FcntlArg;

use crate::{flog::flog, prelude::*, signal::signal_check_cancel, wutil::perror};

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
    // The standard library's pipe is made by `pipe2(O_CLOEXEC)`.
    let (readp, writep) = std::io::pipe().map_err(|error| pipe_refused(&error))?;

    // Ensure our fds are out of the user range.
    let readp = heightenise_fd(readp.into(), true)?;
    let writep = heightenise_fd(writep.into(), true)?;

    Ok(AutoClosePipes {
        read: readp,
        write: writep,
    })
}

/// The error number of `error`, the pipe's refusal, after the warning and the reason are
/// printed.
fn pipe_refused(error: &io::Error) -> Errno {
    let error = Errno::from_io_error(error).unwrap_or(Errno::IO);
    flog!(warning, PIPE_ERROR);
    perror("pipe2", error);
    error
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
    moved_from(fd, input_has_cloexec, FIRST_HIGH_FD)
}

/// [`heightenise_fd`] with the high range beginning at `lowest`.
fn moved_from(fd: OwnedFd, input_has_cloexec: bool, lowest: RawFd) -> Result<OwnedFd, Errno> {
    let raw_fd = fd.as_raw_fd();

    if raw_fd >= lowest {
        if !input_has_cloexec {
            // fish goes on with the descriptor as it is where the flag cannot be set.
            _ = set_close_on_exec(&fd);
        }
        return Ok(fd);
    }

    // Here we are asking the kernel to give us a cloexec fd.
    // Waits on 00-shellcalls2's `atomos_syscall::io::dup_from` (M1): no public call of
    // atomos-syscall copies a descriptor to the lowest free number from a given one on.
    let newfd = nix::fcntl::fcntl(&fd, FcntlArg::F_DUPFD_CLOEXEC(lowest)).map_err(|_| {
        let error = Errno::last();
        perror("fcntl", error);
        error
    })?;

    // SAFETY: `newfd` is the descriptor F_DUPFD_CLOEXEC just made, which nothing else holds:
    // the one owner it is given is this. (Waits on 00-shellcalls2's `dup_from`, M1.)
    Ok(unsafe { OwnedFd::from_raw_fd(newfd) })
}

/// Sets the close-on-exec flag of `fd`, keeping its other flags.
fn set_close_on_exec(fd: &OwnedFd) -> Result<(), Errno> {
    let flags = fcntl_getfd(fd)?;
    if flags.contains(FdFlags::CLOEXEC) {
        return Ok(());
    }
    fcntl_setfd(fd, flags | FdFlags::CLOEXEC)
}

/// Wide character version of `open()` that also sets the close-on-exec flag (atomically when
/// possible).
///
/// # Errors
///
/// As [`open_cloexec`].
pub fn wopen_cloexec(pathname: &wstr, flags: OFlags, mode: Mode) -> Result<File, Errno> {
    open_cloexec(wcs2zstring(pathname).as_c_str(), flags, mode)
}

/// Narrow versions of `wopen_cloexec()`.
///
/// # Errors
///
/// The system's error where the file cannot be opened or its descriptor moved out of the user
/// range; an interruption by a cancelling signal ends the retries with `EINTR`.
pub fn open_cloexec(path: &CStr, flags: OFlags, mode: Mode) -> Result<File, Errno> {
    // atomos-syscall's open sets O_CLOEXEC whatever the flags say.
    retried_until_cancelled(|| {
        let ret = atomos_syscall::fs::open(path, flags, mode);
        ret.and_then(|fd| heightenise_fd(fd, true)).map(File::from)
    })
}

/// What `attempt` answers, made again while a signal interrupts it (`EINTR`), unless that
/// signal is our cancel signal (a SIGINT), which ends the retries.
fn retried_until_cancelled<T>(attempt: impl Fn() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match attempt() {
            Err(Errno::INTR) if signal_check_cancel() == 0 => {}
            answer => return answer,
        }
    }
}

/// POSIX specifies an open option `O_SEARCH` for opening directories for later
/// `fchdir` or `openat`, not for `readdir`. The read permission is not checked,
/// and the x permission is checked on opening. Linux does not have it; `O_PATH` has
/// nearly the same semantics: we can use the fd for openat / fchdir, with only requiring
/// x permission on the directory.
pub const BEST_O_SEARCH: OFlags = OFlags::PATH;

/// Wide character version of `open_dir()` that also sets the close-on-exec flag (atomically when
/// possible).
///
/// # Errors
///
/// As [`open_dir`].
pub fn wopen_dir(pathname: &wstr, flags: OFlags) -> Result<OwnedFd, Errno> {
    open_dir(wcs2zstring(pathname).as_c_str(), flags)
}

/// Narrow version of `wopen_dir()`.
///
/// # Errors
///
/// As [`open_cloexec`], and `ENOTDIR` where the path names no directory.
pub fn open_dir(path: &CStr, flags: OFlags) -> Result<OwnedFd, Errno> {
    open_cloexec(path, flags | OFlags::DIRECTORY, Mode::empty()).map(OwnedFd::from)
}

/// Mark an fd as nonblocking: its open file's status flags gain `O_NONBLOCK`, the others kept.
///
/// # Errors
///
/// The system's error where the descriptor's flags cannot be read or written.
pub fn make_fd_nonblocking(fd: impl AsFd) -> Result<(), Errno> {
    let flags = fcntl_getfl(&fd)?;
    if flags.contains(OFlags::NONBLOCK) {
        return Ok(());
    }
    fcntl_setfl(&fd, flags | OFlags::NONBLOCK)
}

/// Mark an fd as blocking. Its number is one no value of the Shell's may hold (the reader's
/// input, a user's redirection's): the safe call waits on 00-shellcalls2's
/// `atomos_syscall::io::dup_number` (M2), whose copy shares the open file's status flags.
///
/// # Errors
///
/// The system's error where the descriptor's flags cannot be written.
pub fn make_fd_blocking(fd: RawFd) -> Result<(), io::Error> {
    // SAFETY: F_GETFL takes an integer, which the kernel looks up in the process's table and
    // answers EBADF for where nothing is open; it writes no memory. (Waits on M2.)
    let flags = unsafe { libc::fcntl(fd, F_GETFL, 0) };
    let nonblocking = (flags & O_NONBLOCK) == O_NONBLOCK;
    // SAFETY: as above; F_SETFL changes the open file's status flags alone, and writes no memory.
    if nonblocking && unsafe { libc::fcntl(fd, F_SETFL, flags & !O_NONBLOCK) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// A helper type for a File that does not close on drop. A file of a number no value of the
/// Shell's holds is made safely only by a copy of it, which waits on 00-shellcalls2's
/// `atomos_syscall::io::dup_number` (M2).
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
        // SAFETY: the caller's precondition (`FromRawFd`): `fd` is open for as long as this value
        // lives; the file is never dropped (`ManuallyDrop`), so it never closes `fd`, which stays
        // its owner's. (Waits on M2.)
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
        // SAFETY: standard input is the process's own for as long as it runs, and a borrowed
        // file never closes it. (Waits on M2.)
        unsafe { Self::from_raw_fd(libc::STDIN_FILENO) }
    }
}

impl Clone for BorrowedFdFile {
    // BorrowedFdFile may be cloned: this just shares the borrowed fd.
    // It does NOT duplicate the underlying fd.
    fn clone(&self) -> Self {
        // SAFETY: the same descriptor `self` borrows, open for as long as `self`'s owner keeps
        // it; neither copy closes it. (Waits on M2.)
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
    use std::os::fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _, RawFd};

    use atomos_syscall::fs::{Mode, OFlags, fcntl_getfl};
    use atomos_syscall::io::{FdFlags, fcntl_getfd, fcntl_setfd};
    use atomos_syscall_process::Errno;

    use super::{
        BorrowedFdFile, FIRST_HIGH_FD, heightenise_fd, make_autoclose_pipes, make_fd_blocking,
        make_fd_nonblocking, moved_from, open_cloexec, pipe_refused, retried_until_cancelled,
        wopen_dir,
    };
    use crate::{prelude::*, tests::prelude::*};

    /// Whether the process has a descriptor numbered `fd` open, as its `/proc` directory of them
    /// lists it.
    fn is_open(fd: RawFd) -> bool {
        std::fs::symlink_metadata(format!("/proc/self/fd/{fd}")).is_ok()
    }

    /// Verifies: REQ-SHELL-489. Technique: partition (a pipe's two ends). Oracle: specification
    /// (each end closed on exec and numbered 10 or above).
    #[test]
    fn each_pipe_end_is_close_on_exec_and_above_the_user_range() {
        let _serial = serial();
        test_init();
        let pipes: Vec<_> = (0..10)
            .map(|_| make_autoclose_pipes().expect("a pipe is made"))
            .collect();
        for pipe in pipes {
            for fd in [&pipe.read, &pipe.write] {
                assert!(fd.as_raw_fd() >= FIRST_HIGH_FD);
                let flags = fcntl_getfd(fd).expect("the pipe end's own flags");
                assert!(flags.contains(FdFlags::CLOEXEC));
            }
        }
    }

    /// Verifies: REQ-SHELL-489. Technique: partition (a file opened, a directory opened, a high
    /// descriptor without the flag and one with it, a path that names nothing and a file opened
    /// as a directory). Oracle: specification (closed on exec and numbered 10 or above; the
    /// system's error otherwise, POSIX.1-2024 XSH `open`).
    #[test]
    fn a_file_or_directory_opened_is_close_on_exec_and_above_the_user_range() {
        let _serial = serial();
        test_init();
        let file = open_cloexec(c"/dev/null", OFlags::RDONLY, Mode::empty()).expect("opened");
        let directory = wopen_dir(L!("/"), OFlags::RDONLY).expect("the root opened");
        for fd in [file.as_raw_fd(), directory.as_raw_fd()] {
            assert!(fd >= FIRST_HIGH_FD, "{fd}");
        }
        assert!(
            fcntl_getfd(&file)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        fcntl_setfd(&directory, FdFlags::empty()).expect("the flag cleared");
        let directory = heightenise_fd(directory, false).expect("kept above the user range");
        assert!(
            fcntl_getfd(&directory)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        let directory = heightenise_fd(directory, false).expect("kept as it is");
        assert!(
            fcntl_getfd(&directory)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        assert_eq!(
            open_cloexec(c"/nonexistent/aosh", OFlags::RDONLY, Mode::empty()).err(),
            Some(Errno::NOENT)
        );
        assert_eq!(
            wopen_dir(L!("/dev/null"), OFlags::RDONLY).err(),
            Some(Errno::NOTDIR)
        );
    }

    /// Verifies: REQ-SHELL-489. Technique: state transition (blocking, not waiting, not waiting
    /// again, blocking again). Oracle: specification (`O_NONBLOCK` among the open file's status
    /// flags, POSIX.1-2024 XSH `fcntl`).
    #[test]
    fn a_pipe_s_read_end_is_made_one_that_does_not_wait_and_back() {
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let waits = |reader: &std::io::PipeReader| {
            !fcntl_getfl(reader)
                .expect("its flags")
                .contains(OFlags::NONBLOCK)
        };
        assert!(waits(&reader));
        make_fd_nonblocking(&reader).expect("made one that does not wait");
        assert!(!waits(&reader));
        make_fd_nonblocking(&reader).expect("already one that does not wait");
        assert!(!waits(&reader));
        make_fd_blocking(reader.as_raw_fd()).expect("made one that waits");
        assert!(waits(&reader));
        make_fd_blocking(reader.as_raw_fd()).expect("already one that waits");
        assert!(waits(&reader));
    }

    /// Verifies: REQ-SHELL-489. Technique: state transition (a borrowed file dropped, then its
    /// owner). Oracle: specification (the descriptor open until its owner closes it).
    #[test]
    fn a_borrowed_file_leaves_its_descriptor_open_when_dropped() {
        let _serial = serial();
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd = file.as_raw_fd();
        // SAFETY: `file` holds `fd` open past the borrowed file's drop.
        let borrowed = unsafe { BorrowedFdFile::from_raw_fd(fd) };
        #[expect(
            clippy::drop_non_drop,
            reason = "dropping the borrowed file is the act under test: it must not close the descriptor"
        )]
        drop(borrowed);
        // Open still, its owner holding it; once the owner drops it, another test may take the
        // number at once, so that its closing is not looked at.
        assert!(is_open(fd));
        drop(file);
    }

    /// Verifies: REQ-SHELL-489. Technique: error guessing (no descriptor at or above the
    /// floor, the pipe refused, an open interrupted once). Oracle: specification (POSIX.1-2024 XSH
    /// `fcntl`: `EINVAL` for `F_DUPFD` past the limit; the refusal's number returned; an
    /// interrupted open made again).
    #[test]
    fn a_refusal_is_returned_and_an_interruption_is_made_again() {
        let _serial = serial();
        test_init();
        let file = std::fs::File::open("/dev/null").expect("the null device");
        assert_eq!(
            moved_from(file.into(), true, RawFd::MAX).err(),
            Some(Errno::INVAL)
        );
        assert_eq!(
            pipe_refused(&std::io::Error::from(Errno::NFILE)),
            Errno::NFILE
        );
        assert_eq!(pipe_refused(&std::io::Error::other("no number")), Errno::IO);
        let refused = make_fd_blocking(-1).expect_err("no descriptor numbered -1");
        assert_eq!(refused.raw_os_error(), Some(Errno::BADF.raw_os_error()));
        let attempts = std::cell::Cell::new(0);
        let answer = retried_until_cancelled(|| {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                Err(Errno::INTR)
            } else {
                Ok(attempts.get())
            }
        });
        assert_eq!(answer, Ok(2));
    }

    /// Verifies: REQ-SHELL-463. Technique: partition (a borrowed file read whole, read into
    /// several buffers, read as text, and given back as its number). Oracle: specification (the
    /// bytes the file holds; the number it was made of).
    #[test]
    fn a_borrowed_file_reads_as_its_descriptor_and_gives_its_number_back() {
        use std::io::Read as _;

        let (reader, writer) = std::io::pipe().expect("a pipe");
        let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(writer));
        std::io::Write::write_all(&mut writer, b"one two three").expect("written");
        drop(writer);
        let fd = reader.as_raw_fd();
        // SAFETY: `reader` holds `fd` open past every borrowed file made of it.
        let mut borrowed = unsafe { BorrowedFdFile::from_raw_fd(fd) };
        let mut first = [0; 4];
        let mut second = [0; 4];
        let read = borrowed
            .read_vectored(&mut [
                std::io::IoSliceMut::new(&mut first),
                std::io::IoSliceMut::new(&mut second),
            ])
            .expect("read into two buffers");
        assert_eq!((read, &first, &second), (8, b"one ", b"two "));
        let mut text = String::new();
        borrowed.read_to_string(&mut text).expect("read as text");
        assert_eq!(text, "three");
        let mut rest = Vec::new();
        assert_eq!(borrowed.read_to_end(&mut rest).expect("read to the end"), 0);
        assert_eq!(borrowed.into_raw_fd(), fd);
        assert!(is_open(fd));
    }
}
