// SPDX-License-Identifier: Apache-2.0
//
// The call follows rustix 1.1.6's libc backend (`backend/libc/fs`) by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! The file system's call beneath atomos-syscall: `openat2(2)`.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use super::owned_long;
use crate::Errno;

/// `openat2(2)`, through `syscall(2)`: glibc 2.41 has no wrapper.
/// `directory` is a borrowed descriptor, or the working directory
/// (`AT_FDCWD`) where it is none.
pub(crate) fn openat2(
    directory: Option<BorrowedFd<'_>>,
    path: &CStr,
    how: &[u64; 3],
) -> Result<OwnedFd, Errno> {
    let directory = directory.map_or(libc::AT_FDCWD, |directory| directory.as_raw_fd());
    // SAFETY: SC-1 for the path, SC-2 for the directory (borrowed for the
    // call, or `AT_FDCWD`, which names no descriptor); SC-4 -- `how` is the
    // kernel's `struct open_how`, three `u64`s (flags, mode, resolve; `fs`'s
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

/// `flock(2)` of `file` with `operation`: a lock waited for (`LOCK_EX`,
/// `LOCK_SH`) ends with `EINTR` where a handler without `SA_RESTART` ran
/// meanwhile, and is never made again here -- which the standard
/// library's `File::lock` does not promise.
pub(crate) fn flock(file: BorrowedFd<'_>, operation: i32) -> Result<(), Errno> {
    // SAFETY: SC-2 -- the descriptor borrowed for the call; SC-16 -- the
    // operation an integer the kernel checks.
    super::checked(unsafe { libc::flock(file.as_raw_fd(), operation) }).map(drop)
}
