// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/termios/tc.rs`, `src/termios/types.rs`; changed by
//! atomos as the crate's `ATTRIBUTION.md` says file by file.
//!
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
        /// `ICANON`: what is typed is handed on a line at a time, edited
        /// by the line's own keys until its end.
        const ICANON = libc::ICANON;
        /// `ISIG`: Ctrl+C, Ctrl+\ and Ctrl+Z send their signals rather
        /// than their bytes.
        const ISIG = libc::ISIG;
        /// `IEXTEN`: the implementation's own input keys, Ctrl+V among
        /// them, act rather than being handed on.
        const IEXTEN = libc::IEXTEN;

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
        /// `ICRNL`: a carriage return typed is handed on as a line feed.
        const ICRNL = libc::ICRNL;
        /// `INLCR`: a line feed typed is handed on as a carriage return.
        const INLCR = libc::INLCR;
        /// `IGNCR`: a carriage return typed is dropped.
        const IGNCR = libc::IGNCR;
        /// `ISTRIP`: the eighth bit of each byte typed is cleared.
        const ISTRIP = libc::ISTRIP;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

bitflags! {
    /// `c_oflag`'s bits: how the terminal treats what is written to it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct OutputModes: u32 {
        /// `OPOST`: what is written is processed -- a line feed made a
        /// carriage return and a line feed, among others -- rather than
        /// sent as it is.
        const OPOST = libc::OPOST;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

bitflags! {
    /// `c_cflag`'s bits: the line's own settings.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ControlModes: u32 {
        /// `CS8`: eight bits a character.
        const CS8 = libc::CS8;
        /// `CREAD`: the line's receiver on.
        const CREAD = libc::CREAD;
        /// `CLOCAL`: the modem's lines ignored -- a line with no carrier
        /// is opened and read all the same.
        const CLOCAL = libc::CLOCAL;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

/// A serial line's speed, both ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Speed {
    /// 9,600 baud: the kernel's own speed for a serial console it is told
    /// no other.
    Baud9600,
}

impl Speed {
    /// The speed as `c_cflag`'s `CBAUD` bits and `c_ispeed` and `c_ospeed`
    /// say it.
    const fn bits(self) -> libc::speed_t {
        match self {
            Self::Baud9600 => libc::B9600,
        }
    }
}

/// A terminal's settings, `struct termios`, as [`tcgetattr`] read them:
/// set again whole by [`tcsetattr`], with only the modes and the speed
/// changed.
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

    /// The output modes: whether what is written is processed.
    #[must_use]
    pub fn output_modes(&self) -> OutputModes {
        OutputModes::from_bits_retain(self.raw.c_oflag)
    }

    /// The same settings with `modes` as the output modes.
    #[must_use]
    pub fn with_output_modes(mut self, modes: OutputModes) -> Self {
        self.raw.c_oflag = modes.bits();
        self
    }

    /// The control modes: the line's character size and receiver, among
    /// others, and its speed's bits.
    #[must_use]
    pub fn control_modes(&self) -> ControlModes {
        ControlModes::from_bits_retain(self.raw.c_cflag)
    }

    /// The same settings with `modes` as the control modes, the speed's
    /// bits among them as `modes` has them.
    #[must_use]
    pub fn with_control_modes(mut self, modes: ControlModes) -> Self {
        self.raw.c_cflag = modes.bits();
        self
    }

    /// The line's speed, where it is one [`Speed`] names, both ways.
    #[must_use]
    pub fn speed(&self) -> Option<Speed> {
        let bits = self.raw.c_cflag & libc::CBAUD;
        [Speed::Baud9600]
            .into_iter()
            .find(|speed| speed.bits() == bits)
    }

    /// The same settings at `speed` both ways, as `cfsetspeed(3)` sets it:
    /// `c_cflag`'s `CBAUD` bits, and the input and output speeds beside
    /// them.
    #[must_use]
    pub fn with_speed(mut self, speed: Speed) -> Self {
        self.raw.c_cflag = (self.raw.c_cflag & !libc::CBAUD) | speed.bits();
        self.raw.c_ispeed = speed.bits();
        self.raw.c_ospeed = speed.bits();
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
    use std::os::fd::{AsRawFd as _, OwnedFd};

    use super::{ControlModes, InputModes, LocalModes, OptionalActions, OutputModes, Speed};
    use crate::Errno;

    /// A pseudo-terminal's two ends: the side a program reads as its
    /// terminal, and the controlling side.
    fn terminal() -> (OwnedFd, OwnedFd) {
        let (controller, side) = crate::raw::termios::pseudo_terminal();
        (side, controller)
    }

    /// A terminal's settings are read into a `struct termios` and set from one
    /// through the borrowed descriptor, and read back as they were set.
    ///
    /// Verifies: SC-2, SC-4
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
    fn flow_control_is_turned_off_and_the_other_input_modes_kept() {
        let (side, _controller) = terminal();
        let was = super::tcgetattr(&side).expect("a terminal");
        let without =
            was.with_input_modes(was.input_modes() - InputModes::IXON - InputModes::IXOFF);
        super::tcsetattr(&side, OptionalActions::Flush, &without).expect("set");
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
    fn a_line_is_set_to_its_speed_and_its_output_sent_as_written() {
        let (side, _controller) = terminal();
        let was = super::tcgetattr(&side).expect("a terminal");
        // A pseudo-terminal starts at 38,400 baud, which no Speed names.
        assert_eq!(was.speed(), None);
        assert!(was.output_modes().contains(OutputModes::OPOST));
        let line = was
            .with_output_modes(was.output_modes() - OutputModes::OPOST)
            .with_control_modes(
                was.control_modes()
                    | ControlModes::CS8
                    | ControlModes::CREAD
                    | ControlModes::CLOCAL,
            )
            .with_speed(Speed::Baud9600);
        super::tcsetattr(&side, OptionalActions::Flush, &line).expect("set");
        let read = super::tcgetattr(&side).expect("read");
        assert_eq!(read.speed(), Some(Speed::Baud9600));
        assert!(!read.output_modes().contains(OutputModes::OPOST));
        assert!(
            read.control_modes()
                .contains(ControlModes::CS8 | ControlModes::CREAD | ControlModes::CLOCAL)
        );
    }

    /// `TIOCGWINSZ` writes a terminal's size into a `struct winsize`, and a
    /// file that is no terminal is refused for every terminal request.
    ///
    /// Verifies: SC-7
    #[test]
    fn a_file_is_no_terminal() {
        let file = std::fs::File::open("/proc/self/status").expect("a file");
        let not = Errno::NOTTY;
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

    /// The two ends `openpty` made are two descriptors of this process, each
    /// open and owned by its own `OwnedFd`: the controlling side the
    /// multiplexer's, the other a terminal of `/dev/pts`.
    ///
    /// Verifies: SC-5
    #[test]
    fn the_two_ends_of_a_test_terminal_are_two_open_descriptors_each_of_its_kind() {
        let (side, controller) = terminal();
        assert_ne!(side.as_raw_fd(), controller.as_raw_fd());
        let file = |end: &OwnedFd| {
            std::fs::read_link(format!("/proc/self/fd/{}", end.as_raw_fd())).expect("open")
        };
        assert_eq!(
            file(&controller).file_name(),
            Some(std::ffi::OsStr::new("ptmx"))
        );
        let side_file = file(&side);
        assert!(side_file.starts_with("/dev/pts"), "{side_file:?}");
        assert!(super::tcgetattr(&side).is_ok());
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        assert_eq!(InputModes::IXON.bits(), linux_raw_sys::general::IXON);
        assert_eq!(InputModes::IXOFF.bits(), linux_raw_sys::general::IXOFF);
        assert_eq!(LocalModes::ECHO.bits(), linux_raw_sys::general::ECHO);
        assert_eq!(OutputModes::OPOST.bits(), linux_raw_sys::general::OPOST);
        assert_eq!(ControlModes::CLOCAL.bits(), linux_raw_sys::general::CLOCAL);
    }
}
