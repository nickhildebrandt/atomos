// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI header `linux/vt.h` and
// console_ioctl(2); nothing of rustix.

//! A switch of the console's virtual terminal.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `VT_ACTIVATE` of `linux/vt.h`, which neither glibc's headers nor `libc`
/// name.
pub(crate) const VT_ACTIVATE: libc::Ioctl = 0x5606;

/// `ioctl(VT_ACTIVATE)`: the virtual terminal numbered `number` brought to
/// the front.
pub(crate) fn vt_activate(terminal: BorrowedFd<'_>, number: libc::c_ulong) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `VT_ACTIVATE` is defined with the terminal's
    // number as an `unsigned long` handed by value, which this is: the
    // kernel reads no memory of the caller's.
    checked(unsafe { libc::ioctl(terminal.as_raw_fd(), VT_ACTIVATE, number) }).map(drop)
}
