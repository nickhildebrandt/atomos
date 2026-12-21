// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/termios`) by
// Dan Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! A terminal's settings and size.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use super::{checked, zeroed};
use crate::Errno;

/// `tcgetattr(3)`.
pub(crate) fn tcgetattr(terminal: BorrowedFd<'_>) -> Result<libc::termios, Errno> {
    let mut settings: libc::termios = zeroed();
    // SAFETY: SC-2; SC-4 -- a `struct termios` the call writes.
    checked(unsafe { libc::tcgetattr(terminal.as_raw_fd(), &raw mut settings) })?;
    Ok(settings)
}

/// `tcsetattr(3)`.
pub(crate) fn tcsetattr(
    terminal: BorrowedFd<'_>,
    when: libc::c_int,
    settings: &libc::termios,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- the borrowed `struct termios` the call reads.
    checked(unsafe { libc::tcsetattr(terminal.as_raw_fd(), when, settings) }).map(drop)
}

/// `ioctl(TIOCGWINSZ)`.
pub(crate) fn tcgetwinsize(terminal: BorrowedFd<'_>) -> Result<libc::winsize, Errno> {
    let mut size: libc::winsize = zeroed();
    // SAFETY: SC-2; SC-7 -- `TIOCGWINSZ` is defined with a `struct winsize`
    // the kernel writes, which this is.
    checked(unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCGWINSZ, &raw mut size) })?;
    Ok(size)
}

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

/// A test's terminal: `openpty(3)`'s two ends, the controlling side and
/// the side a program reads as its terminal.
#[cfg(test)]
pub(crate) fn pseudo_terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd as _;
    let (mut controller, mut side) = (-1, -1);
    // SAFETY: two integers the call writes the descriptors into, and null
    // for the name, the settings and the size, which it then leaves as
    // they are.
    let opened = unsafe {
        libc::openpty(
            &raw mut controller,
            &raw mut side,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(opened, 0, "openpty: {}", Errno::last());
    // SAFETY: SC-5 -- both were just made by the call for this process.
    unsafe {
        (
            std::os::fd::OwnedFd::from_raw_fd(controller),
            std::os::fd::OwnedFd::from_raw_fd(side),
        )
    }
}
