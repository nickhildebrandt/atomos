// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `termios` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A terminal: its settings, read and set again, and its size.

use std::os::fd::AsFd;

use bitflags::bitflags;

use crate::{Errno, raw};

bitflags! {
    /// `c_lflag`'s bits: how the terminal treats what is typed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct LocalModes: u32 {
        /// `ECHO`: what is typed is shown.
        const ECHO = libc::ECHO;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

/// A terminal's settings, `struct termios`, as [`tcgetattr`] read them:
/// set again whole by [`tcsetattr`], with only the local modes changed.
#[derive(Debug, Clone, Copy)]
pub struct Termios {
    raw: libc::termios,
}

impl Termios {
    /// The local modes: whether what is typed is shown, among others.
    #[must_use]
    pub fn local_modes(&self) -> LocalModes {
        LocalModes::from_bits_retain(self.raw.c_lflag)
    }

    /// The same settings with `modes` as the local modes.
    #[must_use]
    pub fn with_local_modes(mut self, modes: LocalModes) -> Self {
        self.raw.c_lflag = modes.bits();
        self
    }
}

/// When [`tcsetattr`] sets the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionalActions {
    /// `TCSAFLUSH`: once what was written is sent, what was typed and not
    /// read thrown away.
    Flush,
}

/// A terminal's size, `struct winsize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Winsize {
    /// Its rows.
    pub ws_row: u16,
    /// Its columns.
    pub ws_col: u16,
}

/// `tcgetattr(3)`: a terminal's settings.
///
/// # Errors
///
/// What the kernel answered: `ENOTTY` for a descriptor that is no
/// terminal.
pub fn tcgetattr(terminal: impl AsFd) -> Result<Termios, Errno> {
    raw::termios::tcgetattr(terminal.as_fd()).map(|raw| Termios { raw })
}

/// `tcsetattr(3)`: a terminal's settings set.
///
/// # Errors
///
/// What the kernel answered.
pub fn tcsetattr(
    terminal: impl AsFd,
    when: OptionalActions,
    settings: &Termios,
) -> Result<(), Errno> {
    let when = match when {
        OptionalActions::Flush => libc::TCSAFLUSH,
    };
    raw::termios::tcsetattr(terminal.as_fd(), when, &settings.raw)
}

/// `ioctl(TIOCGWINSZ)`: a terminal's size.
///
/// # Errors
///
/// What the kernel answered: `ENOTTY` for a descriptor that is no
/// terminal.
pub fn tcgetwinsize(terminal: impl AsFd) -> Result<Winsize, Errno> {
    raw::termios::tcgetwinsize(terminal.as_fd()).map(|size| Winsize {
        ws_row: size.ws_row,
        ws_col: size.ws_col,
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use super::{LocalModes, OptionalActions};
    use crate::Errno;

    /// A pseudo-terminal's two ends: the side a program reads as its
    /// terminal, and the controlling side.
    fn terminal() -> (OwnedFd, OwnedFd) {
        let (controller, side) = crate::raw::termios::pseudo_terminal();
        (side, controller)
    }

    #[test]
    fn echo_is_turned_off_and_the_settings_put_back() {
        let (side, _controller) = terminal();
        let was = super::tcgetattr(&side).expect("a terminal");
        assert!(was.local_modes().contains(LocalModes::ECHO));
        let quiet = was.with_local_modes(was.local_modes() - LocalModes::ECHO);
        super::tcsetattr(&side, OptionalActions::Flush, &quiet).expect("set");
        assert!(
            !super::tcgetattr(&side)
                .expect("read")
                .local_modes()
                .contains(LocalModes::ECHO)
        );
        super::tcsetattr(&side, OptionalActions::Flush, &was).expect("put back");
        assert!(
            super::tcgetattr(&side)
                .expect("read")
                .local_modes()
                .contains(LocalModes::ECHO)
        );
    }

    #[test]
    fn a_file_is_no_terminal() {
        let file = std::fs::File::open("/proc/self/status").expect("a file");
        let not = Errno::from_raw_os_error(libc::ENOTTY);
        assert_eq!(super::tcgetattr(&file).map(drop), Err(not));
        assert_eq!(super::tcgetwinsize(&file).map(drop), Err(not));
        let (side, _controller) = terminal();
        let was = super::tcgetattr(&side).expect("a terminal");
        assert_eq!(
            super::tcsetattr(&file, OptionalActions::Flush, &was),
            Err(not)
        );
        assert_eq!(
            super::tcgetwinsize(&side).map(|size| (size.ws_row, size.ws_col)),
            Ok((0, 0))
        );
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        assert_eq!(LocalModes::ECHO.bits(), linux_raw_sys::general::ECHO);
    }
}
