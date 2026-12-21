// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `termios` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A terminal: its settings, read and set again, and its size; and a
//! pseudo-terminal opened, its controlling side and the path of the side a
//! program reads as its terminal.

use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;

use bitflags::bitflags;

use crate::fs::{Mode, OFlags};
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

bitflags! {
    /// `c_iflag`'s bits: how the terminal treats what comes in.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct InputModes: u32 {
        /// `IXON`: Ctrl+S stops the output and Ctrl+Q starts it again.
        const IXON = libc::IXON;
        /// `IXOFF`: the terminal sends Ctrl+S and Ctrl+Q when its input
        /// fills and empties.
        const IXOFF = libc::IXOFF;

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

    /// The input modes: whether Ctrl+S and Ctrl+Q stop and start the
    /// output, among others.
    #[must_use]
    pub fn input_modes(&self) -> InputModes {
        InputModes::from_bits_retain(self.raw.c_iflag)
    }

    /// The same settings with `modes` as the input modes.
    #[must_use]
    pub fn with_input_modes(mut self, modes: InputModes) -> Self {
        self.raw.c_iflag = modes.bits();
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

/// The multiplexer a pseudo-terminal is opened through (pts(4)).
pub const MULTIPLEXER: &str = "/dev/ptmx";

/// A pseudo-terminal: its controlling side, and the number of the side a
/// program reads as its terminal, `/dev/pts/<number>`.
#[derive(Debug)]
pub struct PseudoTerminal {
    /// The controlling side, which a terminal emulator reads and writes.
    pub controller: OwnedFd,
    /// The number of the terminal side.
    pub number: u32,
}

impl PseudoTerminal {
    /// The terminal side's path.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/dev/pts/{}", self.number))
    }
}

/// A new pseudo-terminal, unlocked: `posix_openpt(3)`, `unlockpt(3)` and
/// `ptsname(3)` as the kernel's own calls. The controlling side is opened
/// read and write, closed on `exec`, and is not made the caller's
/// controlling terminal.
///
/// # Errors
///
/// What the kernel answered: `ENOENT` where there is no multiplexer, and
/// `ENOSPC` where every pseudo-terminal is taken.
pub fn open_pseudo_terminal() -> Result<PseudoTerminal, Errno> {
    let controller = crate::fs::open(
        MULTIPLEXER,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    raw::termios::set_pseudo_terminal_lock(controller.as_fd(), false)?;
    let number = raw::termios::pseudo_terminal_number(controller.as_fd())?;
    Ok(PseudoTerminal { controller, number })
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use super::{InputModes, LocalModes, OptionalActions};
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
    fn a_pseudo_terminal_is_opened_unlocked_with_its_number() {
        use std::io::{Read as _, Write as _};
        let terminal = super::open_pseudo_terminal().expect("a pseudo-terminal");
        assert_eq!(
            terminal.path(),
            std::path::PathBuf::from(format!("/dev/pts/{}", terminal.number))
        );
        // Unlocked: the terminal side opens, and what is written to it is
        // read on the controlling side (the terminal's output processing
        // makes the line feed a carriage return and a line feed).
        let mut side = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(terminal.path())
            .expect("the terminal side opens");
        side.write_all(b"ok\n").expect("written");
        let mut read = [0_u8; 4];
        let mut controller = std::fs::File::from(terminal.controller);
        controller.read_exact(&mut read).expect("read");
        assert_eq!(&read, b"ok\r\n");
        assert!(super::tcgetattr(&side).is_ok(), "the side is a terminal");
    }

    #[test]
    fn a_locked_pseudo_terminal_does_not_open_and_a_file_has_no_number() {
        let terminal = super::open_pseudo_terminal().expect("a pseudo-terminal");
        crate::raw::termios::set_pseudo_terminal_lock(
            std::os::fd::AsFd::as_fd(&terminal.controller),
            true,
        )
        .expect("locked");
        let refused = std::fs::File::open(terminal.path()).expect_err("locked");
        assert_eq!(refused.raw_os_error(), Some(libc::EIO));
        let file = std::fs::File::open("/proc/self/status").expect("a file");
        let not = Errno::from_raw_os_error(libc::ENOTTY);
        assert_eq!(
            crate::raw::termios::pseudo_terminal_number(std::os::fd::AsFd::as_fd(&file)),
            Err(not)
        );
        assert_eq!(
            crate::raw::termios::set_pseudo_terminal_lock(std::os::fd::AsFd::as_fd(&file), false),
            Err(not)
        );
        assert_eq!(super::MULTIPLEXER, "/dev/ptmx");
    }

    #[test]
    fn flow_control_is_turned_off_on_a_pseudo_terminal_s_controlling_side() {
        let terminal = super::open_pseudo_terminal().expect("a pseudo-terminal");
        let was = super::tcgetattr(&terminal.controller).expect("its settings");
        let without =
            was.with_input_modes(was.input_modes() - InputModes::IXON - InputModes::IXOFF);
        super::tcsetattr(&terminal.controller, OptionalActions::Flush, &without).expect("set");
        // The terminal side reads the settings the controlling side set.
        let side = std::fs::File::open(terminal.path()).expect("the side");
        let read = super::tcgetattr(&side).expect("read").input_modes();
        assert!(
            !read.intersects(InputModes::IXON | InputModes::IXOFF),
            "{read:?}"
        );
        assert_eq!(
            read | InputModes::IXON | InputModes::IXOFF,
            was.input_modes() | InputModes::IXON | InputModes::IXOFF
        );
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        assert_eq!(InputModes::IXON.bits(), linux_raw_sys::general::IXON);
        assert_eq!(InputModes::IXOFF.bits(), linux_raw_sys::general::IXOFF);
        assert_eq!(LocalModes::ECHO.bits(), linux_raw_sys::general::ECHO);
    }
}
