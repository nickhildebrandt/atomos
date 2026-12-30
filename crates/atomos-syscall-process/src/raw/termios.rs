// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/termios/syscalls.rs`; its fallback
//! from `TCGETS2` and `TCSETS2` to `TCGETS` left out, which every kernel
//! atomos runs makes needless; a test's terminal, by `openpty(3)`, is
//! atomos's own.
//!
//! A terminal's settings, its size, its foreground process group and
//! session, and its queues.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use super::{checked, zeroed};
use crate::Errno;

/// `ioctl(TCGETS2)`: a terminal's settings, its speeds as numbers.
pub(crate) fn tcgetattr(terminal: BorrowedFd<'_>) -> Result<libc::termios2, Errno> {
    let mut settings: libc::termios2 = zeroed();
    // SAFETY: SC-2; SC-4; SC-7 -- `TCGETS2` is defined with a
    // `struct termios2` the kernel writes, which this is.
    checked(unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TCGETS2, &raw mut settings) })?;
    Ok(settings)
}

/// `ioctl(TCSETS2)`, `TCSETSW2` or `TCSETSF2`: a terminal's settings set,
/// at once, once what was written is sent, or then with what was typed
/// thrown away -- `request` one of the three, which the caller's type names.
pub(crate) fn tcsetattr(
    terminal: BorrowedFd<'_>,
    request: libc::Ioctl,
    settings: &libc::termios2,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4; SC-7 -- each of the three requests is defined with
    // a `struct termios2` the kernel reads, which this is, borrowed.
    checked(unsafe { libc::ioctl(terminal.as_raw_fd(), request, settings) }).map(drop)
}

/// `ioctl(TIOCGWINSZ)`.
pub(crate) fn tcgetwinsize(terminal: BorrowedFd<'_>) -> Result<libc::winsize, Errno> {
    let mut size: libc::winsize = zeroed();
    // SAFETY: SC-2; SC-7 -- `TIOCGWINSZ` is defined with a `struct winsize`
    // the kernel writes, which this is.
    checked(unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCGWINSZ, &raw mut size) })?;
    Ok(size)
}

/// `ioctl(TIOCSWINSZ)`.
pub(crate) fn tcsetwinsize(terminal: BorrowedFd<'_>, size: libc::winsize) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `TIOCSWINSZ` is defined with a `struct winsize`
    // the kernel reads, which this is, borrowed.
    checked(unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) })
        .map(drop)
}

/// `tcgetpgrp(3)`: the terminal's foreground process group; nought where
/// it has none.
pub(crate) fn tcgetpgrp(terminal: BorrowedFd<'_>) -> Result<libc::pid_t, Errno> {
    // SAFETY: SC-2; SC-16 -- a descriptor alone; the C library's
    // `TIOCGPGRP` writes its own integer.
    checked(unsafe { libc::tcgetpgrp(terminal.as_raw_fd()) })
}

/// `tcsetpgrp(3)`: the terminal's foreground process group set.
pub(crate) fn tcsetpgrp(terminal: BorrowedFd<'_>, group: libc::pid_t) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-16 -- a descriptor and an integer; the C library's
    // `TIOCSPGRP` reads its own copy of it.
    checked(unsafe { libc::tcsetpgrp(terminal.as_raw_fd(), group) }).map(drop)
}

/// `tcgetsid(3)`: the session the terminal controls.
pub(crate) fn tcgetsid(terminal: BorrowedFd<'_>) -> Result<libc::pid_t, Errno> {
    // SAFETY: SC-2; SC-16 -- a descriptor alone; the C library's
    // `TIOCGSID` writes its own integer.
    checked(unsafe { libc::tcgetsid(terminal.as_raw_fd()) })
}

/// `tcflush(3)`: what was typed and not read, what was written and not
/// sent, or both, thrown away -- `queue` one of `TCIFLUSH`, `TCOFLUSH` and
/// `TCIOFLUSH`, which the caller's type names.
pub(crate) fn tcflush(terminal: BorrowedFd<'_>, queue: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-16 -- a descriptor and an integer.
    checked(unsafe { libc::tcflush(terminal.as_raw_fd(), queue) }).map(drop)
}

/// `tcdrain(3)`: returns once everything written to the terminal is sent.
pub(crate) fn tcdrain(terminal: BorrowedFd<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-16 -- a descriptor alone.
    checked(unsafe { libc::tcdrain(terminal.as_raw_fd()) }).map(drop)
}

/// A test's terminal: `openpty(3)`'s two ends, the controlling side and
/// the side a program reads as its terminal.
#[cfg(test)]
pub(crate) fn pseudo_terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd as _;
    let (mut controller, mut side) = (-1, -1);
    // SAFETY: SC-4 -- two integers the call writes the descriptors into,
    // and null for the name, the settings and the size, which it then
    // leaves as they are.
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
    // SAFETY: SC-5 -- the controller was just made by the call for this
    // process, and nothing else owns it.
    let controller = unsafe { std::os::fd::OwnedFd::from_raw_fd(controller) };
    // SAFETY: SC-5 -- as the controller, its terminal's side.
    let side = unsafe { std::os::fd::OwnedFd::from_raw_fd(side) };
    (controller, side)
}
