// SPDX-License-Identifier: Apache-2.0

//! The calls a file's replacement makes in a directory: a file opened or
//! made, a directory made, a name linked or taken away, a file system told
//! or synced (decision 0200, its amendment of 2026-12-24). The replacement
//! makes them here ([`crate::replacement`]), and so does atomos-syscall's
//! `fs`, which hands them on through its own types: each call is made here,
//! and only here.
//!
//! Each names a directory by an [`At`] -- an open descriptor, borrowed for
//! the call, or the working directory -- and takes the kernel's own flags
//! and mode, as the manual page names them.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};

use crate::{Errno, raw};

/// Where a path that does not start at the root is looked up.
#[derive(Debug, Clone, Copy)]
pub enum At<'a> {
    /// The process's working directory (`AT_FDCWD`).
    WorkingDirectory,
    /// An open directory, borrowed for the call.
    Directory(BorrowedFd<'a>),
}

impl At<'_> {
    /// The number the call is handed: the descriptor, valid while it is
    /// borrowed, or `AT_FDCWD`.
    fn raw(self) -> RawFd {
        match self {
            Self::WorkingDirectory => libc::AT_FDCWD,
            Self::Directory(directory) => directory.as_raw_fd(),
        }
    }
}

/// `openat(2)`: the file at `path` opened, or made, as `flags` say, with
/// `mode` less the umask where it is made.
///
/// # Errors
///
/// What the kernel answered.
pub fn openat(directory: At<'_>, path: &CStr, flags: u32, mode: u32) -> Result<OwnedFd, Errno> {
    raw::file::openat(directory.raw(), path, flags, mode)
}

/// `mkdirat(2)`: a directory made, with `mode` less the umask.
///
/// # Errors
///
/// What the kernel answered.
pub fn mkdirat(directory: At<'_>, path: &CStr, mode: u32) -> Result<(), Errno> {
    raw::file::mkdirat(directory.raw(), path, mode)
}

/// `linkat(2)`: a second name of the file at `from`, as `flags` say.
///
/// # Errors
///
/// What the kernel answered: [`Errno::EXIST`] where `to` is taken.
pub fn linkat(
    from_directory: At<'_>,
    from: &CStr,
    to_directory: At<'_>,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    raw::file::linkat(from_directory.raw(), from, to_directory.raw(), to, flags)
}

/// `unlinkat(2)`: a name taken away, a directory's where `flags` hold
/// `AT_REMOVEDIR`.
///
/// # Errors
///
/// What the kernel answered.
pub fn unlinkat(directory: At<'_>, path: &CStr, flags: u32) -> Result<(), Errno> {
    raw::file::unlinkat(directory.raw(), path, flags)
}

/// `renameat2(2)`: a name moved, as `flags` say -- the replacement's and
/// the move's alone ([`crate::replacement`]).
pub(crate) fn renameat2(
    from_directory: At<'_>,
    from: &CStr,
    to_directory: At<'_>,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    raw::file::renameat2(from_directory.raw(), from, to_directory.raw(), to, flags)
}

/// `fstatfs(2)`: the file system an open file is on.
///
/// # Errors
///
/// What the kernel answered.
pub fn fstatfs(file: BorrowedFd<'_>) -> Result<libc::statfs, Errno> {
    raw::file::fstatfs(file)
}

/// `syncfs(2)`: everything written to the file system an open file is on
/// -- every file's data and every folder's names -- on its disk: one call
/// for many files, where an `fsync(2)` each would wait for the disk once a
/// file.
///
/// # Errors
///
/// What the kernel answered: [`Errno::IO`] where writing failed.
pub fn syncfs(file: BorrowedFd<'_>) -> Result<(), Errno> {
    raw::file::syncfs(file)
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::os::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    use super::{At, fstatfs, linkat, mkdirat, openat, renameat2, syncfs, unlinkat};
    use crate::Errno;

    /// The C string of `path`.
    fn c(path: &std::path::Path) -> CString {
        CString::new(path.as_os_str().as_bytes()).expect("no NUL")
    }

    /// Verifies: REQ-FILE-1's calls. Technique: state transition -- a
    /// directory and a file made, a second name linked, moved, taken away,
    /// in an open directory and by the working directory's absolute path.
    /// Oracle: the file system read back by std, and the kernel's refusal
    /// of a name that is taken.
    #[test]
    fn each_call_reaches_the_name_it_is_handed() {
        let scratch = tempfile::tempdir().expect("a directory");
        let directory = std::fs::File::open(scratch.path()).expect("opened");
        let at = At::Directory(directory.as_fd());
        mkdirat(at, c"inner", 0o700).expect("made");
        assert!(scratch.path().join("inner").is_dir());
        assert_eq!(mkdirat(at, c"inner", 0o700), Err(Errno::EXIST));
        let made = openat(
            At::WorkingDirectory,
            &c(&scratch.path().join("file")),
            (libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC).cast_unsigned(),
            0o600,
        )
        .expect("made");
        drop(made);
        linkat(at, c"file", at, c"second", 0).expect("linked");
        assert_eq!(linkat(at, c"file", at, c"second", 0), Err(Errno::EXIST));
        renameat2(at, c"second", at, c"third", libc::RENAME_NOREPLACE).expect("moved");
        assert_eq!(
            renameat2(at, c"third", at, c"file", libc::RENAME_NOREPLACE),
            Err(Errno::EXIST)
        );
        unlinkat(at, c"third", 0).expect("taken away");
        unlinkat(at, c"inner", libc::AT_REMOVEDIR.cast_unsigned()).expect("taken away");
        let mut names: Vec<_> = std::fs::read_dir(scratch.path())
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["file"]);
        assert_eq!(unlinkat(at, c"third", 0), Err(Errno::NOENT));
        syncfs(directory.as_fd()).expect("synced");
        assert!(fstatfs(directory.as_fd()).expect("told").f_bsize > 0);
    }
}
