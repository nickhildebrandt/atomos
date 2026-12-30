// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI header `linux/input.h` (Linux 6.12).
//!
//! evdev's one request atomos makes of an event device: `EVIOCGABS`, an
//! absolute axis's range, resolution and value, read from the device's
//! node. The structure is uinput's `struct input_absinfo`, declared in
//! `raw::uinput` and held to the header by `uinput`'s tests.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;
use super::uinput::AbsoluteInformation;

/// `'E'`: the type byte of every evdev request.
const BASE: libc::Ioctl = 0x45;

/// `_IOC_READ`: a request whose argument the kernel writes.
const READ: libc::Ioctl = 2;

/// `ABS_MAX`: the last absolute axis. `EVIOCGABS` numbers its axes from
/// 0x40, and a number past 0x7f would be another request.
pub(crate) const ABSOLUTE_MAX: u16 = 0x3f;

/// `EVIOCGABS(axis)`, of an axis up to [`ABSOLUTE_MAX`].
pub(crate) const fn absolute_request(axis: u16) -> libc::Ioctl {
    (READ << 30)
        | ((size_of::<AbsoluteInformation>() as libc::Ioctl) << 16)
        | (BASE << 8)
        | (0x40 + axis as libc::Ioctl)
}

/// `ioctl(EVIOCGABS(axis))`: the axis's information written into
/// `information`. An axis past [`ABSOLUTE_MAX`] is refused before any call.
pub(crate) fn absolute_information(
    device: BorrowedFd<'_>,
    axis: u16,
    information: &mut AbsoluteInformation,
) -> Result<(), Errno> {
    if axis > ABSOLUTE_MAX {
        return Err(Errno::INVAL);
    }
    // SAFETY: SC-2; SC-4 -- a `struct input_absinfo` of integers, borrowed
    // mutably for the call, which writes it whole; SC-7, `EVIOCGABS` of an
    // axis checked above to be one, whose size is that structure's.
    checked(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            absolute_request(axis),
            std::ptr::from_mut(information),
        )
    })
    .map(drop)
}
