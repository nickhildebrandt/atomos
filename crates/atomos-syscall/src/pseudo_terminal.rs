// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/pty.rs`; the multiplexer is opened, unlocked and its
//! number read in one call.
//!
//! A pseudo-terminal opened: its controlling side, which a terminal
//! emulator reads and writes, and the path of the side a program reads as
//! its terminal. Its settings are a terminal's, `atomos_syscall_process::
//! termios`; the multiplexer is a file opened here.

use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;

use atomos_syscall_process::Errno;

use crate::fs::{Mode, OFlags};
use crate::raw;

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
pub fn open() -> Result<PseudoTerminal, Errno> {
    let controller = crate::fs::open(MULTIPLEXER, OFlags::RDWR | OFlags::NOCTTY, Mode::empty())?;
    raw::pseudo_terminal::set_pseudo_terminal_lock(controller.as_fd(), false)?;
    let number = raw::pseudo_terminal::pseudo_terminal_number(controller.as_fd())?;
    Ok(PseudoTerminal { controller, number })
}

/// The number of the terminal side of `controller`, a pseudo-terminal's
/// controlling side (`ioctl(TIOCGPTN)`, as `ptsname(3)` asks it): what a
/// program handed a descriptor to be such a side tells it by, as only a
/// controlling side answers it -- a terminal side, any other terminal and
/// any other file are refused.
///
/// # Errors
///
/// What the kernel answered: `ENOTTY` for a descriptor that is no
/// pseudo-terminal's controlling side.
pub fn number(controller: impl AsFd) -> Result<u32, Errno> {
    raw::pseudo_terminal::pseudo_terminal_number(controller.as_fd())
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::termios::{self, InputModes, OptionalActions};

    #[test]
    fn a_pseudo_terminal_is_opened_unlocked_with_its_number() {
        use std::io::{Read as _, Write as _};
        let terminal = super::open().expect("a pseudo-terminal");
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
        assert!(termios::tcgetattr(&side).is_ok(), "the side is a terminal");
    }

    #[test]
    fn only_a_controlling_side_answers_its_number() {
        let terminal = super::open().expect("a pseudo-terminal");
        assert_eq!(super::number(&terminal.controller), Ok(terminal.number));
        let side = std::fs::File::open(terminal.path()).expect("the terminal side");
        assert_eq!(super::number(&side), Err(Errno::NOTTY));
        let file = std::fs::File::open("/proc/self/status").expect("a file");
        assert_eq!(super::number(&file), Err(Errno::NOTTY));
    }

    #[test]
    fn a_locked_pseudo_terminal_does_not_open_and_a_file_has_no_number() {
        let terminal = super::open().expect("a pseudo-terminal");
        crate::raw::pseudo_terminal::set_pseudo_terminal_lock(
            std::os::fd::AsFd::as_fd(&terminal.controller),
            true,
        )
        .expect("locked");
        let refused = std::fs::File::open(terminal.path()).expect_err("locked");
        assert_eq!(refused.raw_os_error(), Some(libc::EIO));
        let file = std::fs::File::open("/proc/self/status").expect("a file");
        let not = Errno::NOTTY;
        assert_eq!(
            crate::raw::pseudo_terminal::pseudo_terminal_number(std::os::fd::AsFd::as_fd(&file)),
            Err(not)
        );
        assert_eq!(
            crate::raw::pseudo_terminal::set_pseudo_terminal_lock(
                std::os::fd::AsFd::as_fd(&file),
                false
            ),
            Err(not)
        );
        assert_eq!(super::MULTIPLEXER, "/dev/ptmx");
    }

    #[test]
    fn flow_control_is_turned_off_on_a_pseudo_terminal_s_controlling_side() {
        let terminal = super::open().expect("a pseudo-terminal");
        let was = termios::tcgetattr(&terminal.controller).expect("its settings");
        let without =
            was.with_input_modes(was.input_modes() - InputModes::IXON - InputModes::IXOFF);
        termios::tcsetattr(&terminal.controller, OptionalActions::Flush, &without).expect("set");
        // The terminal side reads the settings the controlling side set.
        let side = std::fs::File::open(terminal.path()).expect("the side");
        let read = termios::tcgetattr(&side).expect("read").input_modes();
        assert!(
            !read.intersects(InputModes::IXON | InputModes::IXOFF),
            "{read:?}"
        );
        assert_eq!(
            read | InputModes::IXON | InputModes::IXOFF,
            was.input_modes() | InputModes::IXON | InputModes::IXOFF
        );
    }
}
