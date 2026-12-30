// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/linux_raw/pty/syscalls.rs`; changed by atomos
//! as the crate's `ATTRIBUTION.md` says file by file.
//!
//! A pseudo-terminal's lock and number.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `ioctl(TIOCSPTLCK)`: a pseudo-terminal's lock set or cleared.
pub(crate) fn set_pseudo_terminal_lock(
    controller: BorrowedFd<'_>,
    locked: bool,
) -> Result<(), Errno> {
    let lock = libc::c_int::from(locked);
    // SAFETY: SC-2; SC-7 -- `TIOCSPTLCK` is defined with an `int` the
    // kernel reads, which this is, borrowed for the call.
    checked(unsafe { libc::ioctl(controller.as_raw_fd(), libc::TIOCSPTLCK, &raw const lock) })
        .map(drop)
}

/// `ioctl(TIOCGPTN)`: the number of a pseudo-terminal's terminal side.
pub(crate) fn pseudo_terminal_number(controller: BorrowedFd<'_>) -> Result<u32, Errno> {
    let mut number: libc::c_uint = 0;
    // SAFETY: SC-2; SC-4; SC-7 -- `TIOCGPTN` is defined with an `unsigned
    // int` the kernel writes, which this is, read only after the call
    // succeeded.
    checked(unsafe { libc::ioctl(controller.as_raw_fd(), libc::TIOCGPTN, &raw mut number) })?;
    Ok(number)
}
