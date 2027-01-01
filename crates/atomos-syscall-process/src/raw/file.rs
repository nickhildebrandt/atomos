// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/fs/syscalls.rs`; changed by atomos as
//! the crate's `ATTRIBUTION.md` says file by file.
//!
//! The calls a file's replacement makes in a directory -- a file opened or
//! made, a name linked, taken away or moved, a file system synced or told
//! -- the file opened beneath a directory through no link (`openat2`), and
//! a file's times set by its name (`utimensat`), moved here from
//! atomos-syscall's `raw::fs` with their `SAFETY` comments, so that the one
//! replacement and the CI's driver build where atomos-syscall does not
//! (decision 0200, its amendment of 2026-12-24).

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};

use super::{checked, owned, owned_long, zeroed};
use crate::Errno;

/// `openat(2)`. `directory` is an open descriptor or `AT_FDCWD`, as
/// [`At`](crate::file::At) alone makes it.
pub(crate) fn openat(
    directory: RawFd,
    path: &CStr,
    flags: u32,
    mode: u32,
) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory (open for the
    // borrow `file::At` holds, or `AT_FDCWD`, which names no descriptor),
    // SC-5 for what it returns; the flags and the mode are integers the
    // kernel checks.
    owned(unsafe {
        libc::openat(
            directory,
            path.as_ptr(),
            flags.cast_signed(),
            libc::c_uint::from(mode),
        )
    })
}

/// `openat2(2)`, through `syscall(2)`: glibc 2.41 has no wrapper.
/// `directory` is an open descriptor or `AT_FDCWD`, as
/// [`At`](crate::file::At) alone makes it.
pub(crate) fn openat2(directory: RawFd, path: &CStr, how: &[u64; 3]) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory (open for the
    // borrow `file::At` holds, or `AT_FDCWD`, which names no descriptor); SC-4 -- `how` is the
    // kernel's `struct open_how`, three `u64`s (flags, mode, resolve; `file`'s
    // tests hold the layout), borrowed for the call and told by its size;
    // SC-5 for what it returns.
    owned_long(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            directory,
            path.as_ptr(),
            std::ptr::from_ref(how),
            std::mem::size_of::<[u64; 3]>(),
        )
    })
}

/// `mkdirat(2)`.
pub(crate) fn mkdirat(directory: RawFd, path: &CStr, mode: u32) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`; the mode is an integer.
    checked(unsafe { libc::mkdirat(directory, path.as_ptr(), mode) }).map(drop)
}

/// `mknodat(2)`.
pub(crate) fn mknodat(directory: RawFd, path: &CStr, mode: u32, device: u64) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`; the mode and the device are
    // integers.
    checked(unsafe { libc::mknodat(directory, path.as_ptr(), mode, device) }).map(drop)
}

/// `utimensat(2)`. `directory` is an open descriptor or `AT_FDCWD`, as
/// [`At`](crate::file::At) alone makes it.
pub(crate) fn utimensat(
    directory: RawFd,
    path: &CStr,
    times: &[libc::timespec; 2],
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory as `openat`; SC-4 --
    // the two `timespec`s the call reads, borrowed for it.
    checked(unsafe {
        libc::utimensat(
            directory,
            path.as_ptr(),
            times.as_ptr(),
            flags.cast_signed(),
        )
    })
    .map(drop)
}

/// `linkat(2)`: the one call of atomos that gives a file a second name,
/// made for the one replacement and for what lays hard links as data
/// (`crate::replacement`, `crate::file::linkat`).
#[expect(
    clippy::disallowed_methods,
    reason = "the one link of atomos: the replacement's and the hard links laid as data \
              (CONTRIBUTING §5d rule 52)"
)]
pub(crate) fn linkat(
    from_directory: RawFd,
    from: &CStr,
    to_directory: RawFd,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 for both paths, SC-2 for both directories as `openat`.
    checked(unsafe {
        libc::linkat(
            from_directory,
            from.as_ptr(),
            to_directory,
            to.as_ptr(),
            flags.cast_signed(),
        )
    })
    .map(drop)
}

/// `unlinkat(2)`.
pub(crate) fn unlinkat(directory: RawFd, path: &CStr, flags: u32) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`.
    checked(unsafe { libc::unlinkat(directory, path.as_ptr(), flags.cast_signed()) }).map(drop)
}

/// `renameat2(2)`: the one call of atomos that moves a name, made for the
/// one replacement and the one move (`crate::replacement`).
#[expect(
    clippy::disallowed_methods,
    reason = "the one rename of atomos: the replacement's and the move's (CONTRIBUTING §5d rule 52)"
)]
pub(crate) fn renameat2(
    from_directory: RawFd,
    from: &CStr,
    to_directory: RawFd,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 for both paths, SC-2 for both directories as `openat`.
    checked(unsafe {
        libc::renameat2(
            from_directory,
            from.as_ptr(),
            to_directory,
            to.as_ptr(),
            flags,
        )
    })
    .map(drop)
}

/// `fstatfs(2)`.
pub(crate) fn fstatfs(file: BorrowedFd<'_>) -> Result<libc::statfs, Errno> {
    let mut status: libc::statfs = zeroed();
    // SAFETY: SC-2; SC-4 -- a `struct statfs` the call writes.
    checked(unsafe { libc::fstatfs(file.as_raw_fd(), &raw mut status) })?;
    Ok(status)
}

/// `fcntl(F_GET_SEALS)`: the seals a memory file carries (`F_SEAL_*`),
/// which the unchanging kind of the one mapping is judged by (SC-20);
/// moved here from atomos-syscall's `fcntl`, whose `fcntl_get_seals` hands
/// it on, so that the judgement and the mapping are in one crate.
pub(crate) fn get_seals(file: BorrowedFd<'_>) -> Result<u32, Errno> {
    // SAFETY: SC-2; SC-16 -- a command that takes no argument, and reads
    // or writes no memory of ours.
    checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) }).map(i32::cast_unsigned)
}

/// `syncfs(2)`.
pub(crate) fn syncfs(file: BorrowedFd<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2; no other argument.
    checked(unsafe { libc::syncfs(file.as_raw_fd()) }).map(drop)
}
