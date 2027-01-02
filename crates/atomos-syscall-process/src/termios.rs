// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/termios/tc.rs`, `src/termios/types.rs`; the
//! settings' fields private, read and changed by methods (REQ-SYSCALL-29),
//! the control characters by an enum of the kernel's names, raw mode in safe
//! code as cfmakeraw(3) defines it, and the foreground group read as `None`
//! where a terminal has none, are atomos's own.
//!
//! A terminal: its settings, read and set again -- the input, output,
//! control and local modes, the control characters and the speeds --, its
//! size, its foreground process group and session, and its queues.
//!
//! The settings are the kernel's `struct termios2`, read by `TCGETS2` and
//! set by `TCSETS2`: a speed is its number of bits a second, any the
//! terminal takes, never only the `B*` codes the C library's `tcgetattr(3)`
//! knows.

use std::os::fd::AsFd;

use bitflags::bitflags;

use crate::process::Pid;
use crate::{Errno, raw};

bitflags! {
    /// `c_iflag`'s bits: how the terminal treats what comes in.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct InputModes: u32 {
        /// `IGNBRK`: a break ignored.
        const IGNBRK = libc::IGNBRK;
        /// `BRKINT`: a break flushes the queues and sends `SIGINT`.
        const BRKINT = libc::BRKINT;
        /// `IGNPAR`: a byte with a framing or parity error ignored.
        const IGNPAR = libc::IGNPAR;
        /// `PARMRK`: a byte with a parity error marked.
        const PARMRK = libc::PARMRK;
        /// `INPCK`: the parity of what comes in checked.
        const INPCK = libc::INPCK;
        /// `ISTRIP`: the eighth bit of every byte cleared.
        const ISTRIP = libc::ISTRIP;
        /// `INLCR`: a newline read as a carriage return.
        const INLCR = libc::INLCR;
        /// `IGNCR`: a carriage return ignored.
        const IGNCR = libc::IGNCR;
        /// `ICRNL`: a carriage return read as a newline.
        const ICRNL = libc::ICRNL;
        /// `IUCLC`: upper case read as lower case.
        const IUCLC = libc::IUCLC;
        /// `IXON`: Ctrl+S stops the output and Ctrl+Q starts it again.
        const IXON = libc::IXON;
        /// `IXANY`: any byte starts the output again.
        const IXANY = libc::IXANY;
        /// `IXOFF`: the terminal sends Ctrl+S and Ctrl+Q when its input
        /// fills and empties.
        const IXOFF = libc::IXOFF;
        /// `IMAXBEL`: a full input queue rings the bell.
        const IMAXBEL = libc::IMAXBEL;
        /// `IUTF8`: the input is UTF-8, so that an erase takes a character.
        const IUTF8 = libc::IUTF8;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

bitflags! {
    /// `c_oflag`'s bits: how the terminal treats what goes out.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct OutputModes: u32 {
        /// `OPOST`: what goes out is processed, as the other bits say.
        const OPOST = libc::OPOST;
        /// `OLCUC`: lower case written as upper case.
        const OLCUC = libc::OLCUC;
        /// `ONLCR`: a newline written as a carriage return and a newline.
        const ONLCR = libc::ONLCR;
        /// `OCRNL`: a carriage return written as a newline.
        const OCRNL = libc::OCRNL;
        /// `ONOCR`: no carriage return written in the first column.
        const ONOCR = libc::ONOCR;
        /// `ONLRET`: a newline does a carriage return's work.
        const ONLRET = libc::ONLRET;
        /// `OFILL`: fill characters sent for a delay.
        const OFILL = libc::OFILL;
        /// `OFDEL`: the fill character is DEL, not NUL.
        const OFDEL = libc::OFDEL;
        /// `NLDLY`: the mask of the delay after a newline.
        const NLDLY = libc::NLDLY;
        /// `NL0`: no delay after a newline.
        const NL0 = libc::NL0;
        /// `NL1`: a delay after a newline.
        const NL1 = libc::NL1;
        /// `CRDLY`: the mask of the delay after a carriage return.
        const CRDLY = libc::CRDLY;
        /// `CR0`: no delay after a carriage return.
        const CR0 = libc::CR0;
        /// `CR1`: the first delay after a carriage return.
        const CR1 = libc::CR1;
        /// `CR2`: the second delay after a carriage return.
        const CR2 = libc::CR2;
        /// `CR3`: the third delay after a carriage return.
        const CR3 = libc::CR3;
        /// `TABDLY`: the mask of the delay after a tab.
        const TABDLY = libc::TABDLY;
        /// `TAB0`: no delay after a tab.
        const TAB0 = libc::TAB0;
        /// `TAB1`: the first delay after a tab.
        const TAB1 = libc::TAB1;
        /// `TAB2`: the second delay after a tab.
        const TAB2 = libc::TAB2;
        /// `TAB3`: a tab written as spaces, `XTABS`.
        const TAB3 = libc::TAB3;
        /// `BSDLY`: the mask of the delay after a backspace.
        const BSDLY = libc::BSDLY;
        /// `BS0`: no delay after a backspace.
        const BS0 = libc::BS0;
        /// `BS1`: a delay after a backspace.
        const BS1 = libc::BS1;
        /// `FFDLY`: the mask of the delay after a form feed.
        const FFDLY = libc::FFDLY;
        /// `FF0`: no delay after a form feed.
        const FF0 = libc::FF0;
        /// `FF1`: a delay after a form feed.
        const FF1 = libc::FF1;
        /// `VTDLY`: the mask of the delay after a vertical tab.
        const VTDLY = libc::VTDLY;
        /// `VT0`: no delay after a vertical tab.
        const VT0 = libc::VT0;
        /// `VT1`: a delay after a vertical tab.
        const VT1 = libc::VT1;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

bitflags! {
    /// `c_cflag`'s bits: the line's character size, stop bits, parity and
    /// its modem. Its speed's bits (`CBAUD`, `CIBAUD`) are
    /// [`Termios::input_speed`] and [`Termios::output_speed`]', which
    /// [`tcsetattr`] writes over whatever these hold.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ControlModes: u32 {
        /// `CSIZE`: the mask of the character size.
        const CSIZE = libc::CSIZE;
        /// `CS5`: five bits a character.
        const CS5 = libc::CS5;
        /// `CS6`: six bits a character.
        const CS6 = libc::CS6;
        /// `CS7`: seven bits a character.
        const CS7 = libc::CS7;
        /// `CS8`: eight bits a character.
        const CS8 = libc::CS8;
        /// `CSTOPB`: two stop bits, not one.
        const CSTOPB = libc::CSTOPB;
        /// `CREAD`: the receiver on.
        const CREAD = libc::CREAD;
        /// `PARENB`: a parity bit sent and checked.
        const PARENB = libc::PARENB;
        /// `PARODD`: the parity odd, not even.
        const PARODD = libc::PARODD;
        /// `HUPCL`: the modem hung up when the last process closes the
        /// terminal.
        const HUPCL = libc::HUPCL;
        /// `CLOCAL`: the modem's control lines ignored.
        const CLOCAL = libc::CLOCAL;
        /// `CRTSCTS`: flow control by RTS and CTS.
        const CRTSCTS = libc::CRTSCTS;
        /// `CMSPAR`: the parity bit always set or always clear.
        const CMSPAR = libc::CMSPAR;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

bitflags! {
    /// `c_lflag`'s bits: how the terminal treats what is typed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct LocalModes: u32 {
        /// `ISIG`: the interrupt, quit and suspend characters send their
        /// signals to the foreground process group.
        const ISIG = libc::ISIG;
        /// `ICANON`: input read a line at a time, with its editing.
        const ICANON = libc::ICANON;
        /// `XCASE`: upper case shown with a backslash.
        const XCASE = libc::XCASE;
        /// `ECHO`: what is typed is shown.
        const ECHO = libc::ECHO;
        /// `ECHOE`: the erase character erases the character before.
        const ECHOE = libc::ECHOE;
        /// `ECHOK`: the kill character erases the line.
        const ECHOK = libc::ECHOK;
        /// `ECHONL`: a newline shown, even where nothing else is.
        const ECHONL = libc::ECHONL;
        /// `NOFLSH`: the queues kept when a signal's character is typed.
        const NOFLSH = libc::NOFLSH;
        /// `TOSTOP`: a background process group that writes is sent
        /// `SIGTTOU`.
        const TOSTOP = libc::TOSTOP;
        /// `ECHOCTL`: a control character shown as `^X`.
        const ECHOCTL = libc::ECHOCTL;
        /// `ECHOPRT`: what is erased shown between `\` and `/`.
        const ECHOPRT = libc::ECHOPRT;
        /// `ECHOKE`: the kill character erases the line on the screen.
        const ECHOKE = libc::ECHOKE;
        /// `FLUSHO`: the output thrown away, until the discard character is
        /// typed again.
        const FLUSHO = libc::FLUSHO;
        /// `PENDIN`: what was typed is shown again at the next read.
        const PENDIN = libc::PENDIN;
        /// `IEXTEN`: the input's extensions of the implementation, the
        /// literal-next and word-erase characters among them.
        const IEXTEN = libc::IEXTEN;
        /// `EXTPROC`: the editing of a line done by the other side.
        const EXTPROC = libc::EXTPROC;

        // The settings a terminal hands back keep every bit it set.
        const _ = !0;
    }
}

/// A control character's place in `c_cc`, [`Termios::special_code`]'s, the indices of
/// termios(3), each named for what it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpecialCodeIndex {
    /// `VINTR`: sends `SIGINT`, Ctrl+C.
    Interrupt,
    /// `VQUIT`: sends `SIGQUIT`, Ctrl+\.
    Quit,
    /// `VERASE`: erases the character before.
    Erase,
    /// `VKILL`: erases the line.
    Kill,
    /// `VEOF`: ends the input, Ctrl+D.
    EndOfFile,
    /// `VTIME`: in non-canonical mode, the tenths of a second a read
    /// waits.
    Time,
    /// `VMIN`: in non-canonical mode, the bytes a read waits for.
    Minimum,
    /// `VSWTC`: the switch character, which Linux ignores.
    Switch,
    /// `VSTART`: starts the output again, Ctrl+Q.
    Start,
    /// `VSTOP`: stops the output, Ctrl+S.
    Stop,
    /// `VSUSP`: sends `SIGTSTP`, Ctrl+Z.
    Suspend,
    /// `VEOL`: a second end of a line.
    EndOfLine,
    /// `VREPRINT`: shows the line again, Ctrl+R.
    Reprint,
    /// `VDISCARD`: throws the output away until typed again, Ctrl+O.
    Discard,
    /// `VWERASE`: erases the word before, Ctrl+W.
    WordErase,
    /// `VLNEXT`: takes the next character as it is, Ctrl+V.
    LiteralNext,
    /// `VEOL2`: a third end of a line.
    EndOfLine2,
}

impl SpecialCodeIndex {
    /// Every control character, in the order of their indices.
    pub const ALL: [Self; 17] = [
        Self::Interrupt,
        Self::Quit,
        Self::Erase,
        Self::Kill,
        Self::EndOfFile,
        Self::Time,
        Self::Minimum,
        Self::Switch,
        Self::Start,
        Self::Stop,
        Self::Suspend,
        Self::EndOfLine,
        Self::Reprint,
        Self::Discard,
        Self::WordErase,
        Self::LiteralNext,
        Self::EndOfLine2,
    ];

    /// Its index in `c_cc`, as the C library's header numbers it.
    const fn index(self) -> usize {
        match self {
            Self::Interrupt => libc::VINTR,
            Self::Quit => libc::VQUIT,
            Self::Erase => libc::VERASE,
            Self::Kill => libc::VKILL,
            Self::EndOfFile => libc::VEOF,
            Self::Time => libc::VTIME,
            Self::Minimum => libc::VMIN,
            Self::Switch => libc::VSWTC,
            Self::Start => libc::VSTART,
            Self::Stop => libc::VSTOP,
            Self::Suspend => libc::VSUSP,
            Self::EndOfLine => libc::VEOL,
            Self::Reprint => libc::VREPRINT,
            Self::Discard => libc::VDISCARD,
            Self::WordErase => libc::VWERASE,
            Self::LiteralNext => libc::VLNEXT,
            Self::EndOfLine2 => libc::VEOL2,
        }
    }
}

/// The number of control characters the kernel's `struct termios2` holds,
/// `NCCS` of its header.
const CODES: usize = 19;

/// The speeds `c_cflag`'s `CBAUD` field has a code of its own for, each
/// beside its code (termios(3)); any other is `BOTHER`, the number then
/// in `c_ispeed` and `c_ospeed` alone.
const SPEEDS: [(u32, libc::speed_t); 31] = [
    (0, libc::B0),
    (50, libc::B50),
    (75, libc::B75),
    (110, libc::B110),
    (134, libc::B134),
    (150, libc::B150),
    (200, libc::B200),
    (300, libc::B300),
    (600, libc::B600),
    (1_200, libc::B1200),
    (1_800, libc::B1800),
    (2_400, libc::B2400),
    (4_800, libc::B4800),
    (9_600, libc::B9600),
    (19_200, libc::B19200),
    (38_400, libc::B38400),
    (57_600, libc::B57600),
    (115_200, libc::B115200),
    (230_400, libc::B230400),
    (460_800, libc::B460800),
    (500_000, libc::B500000),
    (576_000, libc::B576000),
    (921_600, libc::B921600),
    (1_000_000, libc::B1000000),
    (1_152_000, libc::B1152000),
    (1_500_000, libc::B1500000),
    (2_000_000, libc::B2000000),
    (2_500_000, libc::B2500000),
    (3_000_000, libc::B3000000),
    (3_500_000, libc::B3500000),
    (4_000_000, libc::B4000000),
];

/// `speed`'s code in `CBAUD`: its own where it has one, `BOTHER` else.
fn code(speed: u32) -> libc::speed_t {
    SPEEDS
        .iter()
        .find_map(|&(number, code)| (number == speed).then_some(code))
        .unwrap_or(libc::BOTHER)
}

/// A terminal's settings, `struct termios2`, as [`tcgetattr`] read them
/// and [`tcsetattr`] sets them whole: read by its methods, changed by its
/// `with_` methods alone, each answering the same settings with one part
/// changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Termios {
    /// `c_iflag`.
    input_modes: InputModes,
    /// `c_oflag`.
    output_modes: OutputModes,
    /// `c_cflag`, without the speeds' codes.
    control_modes: ControlModes,
    /// `c_lflag`.
    local_modes: LocalModes,
    /// `c_line`.
    line_discipline: u8,
    /// `c_cc`.
    special_codes: [u8; CODES],
    /// `c_ispeed`, in bits a second.
    input_speed: u32,
    /// `c_ospeed`, in bits a second.
    output_speed: u32,
}

impl Termios {
    /// The settings of `raw`, as the kernel wrote them: the speeds by their
    /// numbers alone, their codes taken out of the control modes.
    const fn from_raw(raw: &libc::termios2) -> Self {
        Self {
            input_modes: InputModes::from_bits_retain(raw.c_iflag),
            output_modes: OutputModes::from_bits_retain(raw.c_oflag),
            control_modes: ControlModes::from_bits_retain(
                raw.c_cflag & !(libc::CBAUD | libc::CIBAUD),
            ),
            local_modes: LocalModes::from_bits_retain(raw.c_lflag),
            line_discipline: raw.c_line,
            special_codes: raw.c_cc,
            input_speed: raw.c_ispeed,
            output_speed: raw.c_ospeed,
        }
    }

    /// The settings as the kernel reads them: the speeds' codes in
    /// `c_cflag` written from the speeds, over any a caller set there,
    /// `BOTHER` for a speed without one of its own, so that the kernel
    /// takes the numbers.
    fn to_raw(self) -> libc::termios2 {
        let control = (self.control_modes.bits() & !(libc::CBAUD | libc::CIBAUD))
            | code(self.output_speed)
            | (code(self.input_speed) << libc::IBSHIFT);
        libc::termios2 {
            c_iflag: self.input_modes.bits(),
            c_oflag: self.output_modes.bits(),
            c_cflag: control,
            c_lflag: self.local_modes.bits(),
            c_line: self.line_discipline,
            c_cc: self.special_codes,
            c_ispeed: self.input_speed,
            c_ospeed: self.output_speed,
        }
    }

    /// The input modes, `c_iflag`: how what comes in is treated -- whether
    /// Ctrl+S and Ctrl+Q stop and start the output, among others.
    #[must_use]
    pub const fn input_modes(&self) -> InputModes {
        self.input_modes
    }

    /// The same settings with `modes` as the input modes.
    #[must_use]
    pub const fn with_input_modes(mut self, modes: InputModes) -> Self {
        self.input_modes = modes;
        self
    }

    /// The output modes, `c_oflag`: how what goes out is treated.
    #[must_use]
    pub const fn output_modes(&self) -> OutputModes {
        self.output_modes
    }

    /// The same settings with `modes` as the output modes.
    #[must_use]
    pub const fn with_output_modes(mut self, modes: OutputModes) -> Self {
        self.output_modes = modes;
        self
    }

    /// The control modes, `c_cflag`: the line's character size, stop bits,
    /// parity and modem; the speeds are [`Termios::input_speed`] and
    /// [`Termios::output_speed`], never bits of these.
    #[must_use]
    pub const fn control_modes(&self) -> ControlModes {
        self.control_modes
    }

    /// The same settings with `modes` as the control modes.
    #[must_use]
    pub const fn with_control_modes(mut self, modes: ControlModes) -> Self {
        self.control_modes = modes;
        self
    }

    /// The local modes, `c_lflag`: how what is typed is treated -- whether
    /// it is shown, among others.
    #[must_use]
    pub const fn local_modes(&self) -> LocalModes {
        self.local_modes
    }

    /// The same settings with `modes` as the local modes.
    #[must_use]
    pub const fn with_local_modes(mut self, modes: LocalModes) -> Self {
        self.local_modes = modes;
        self
    }

    /// The line discipline, `c_line`: nought for a terminal's own
    /// (`N_TTY`).
    #[must_use]
    pub const fn line_discipline(&self) -> u8 {
        self.line_discipline
    }

    /// The same settings with `discipline` as the line discipline.
    #[must_use]
    pub const fn with_line_discipline(mut self, discipline: u8) -> Self {
        self.line_discipline = discipline;
        self
    }

    /// The control character `index` names, `c_cc[index]`: a byte,
    /// nought for none.
    #[must_use]
    pub const fn special_code(&self, index: SpecialCodeIndex) -> u8 {
        // Every index the enum names is below `CODES`: the test of the
        // kernel's numbers holds it.
        match self.special_codes.split_at_checked(index.index()) {
            Some((_, [code, ..])) => *code,
            _ => 0,
        }
    }

    /// The same settings with `code` as the control character `index`
    /// names.
    #[must_use]
    pub const fn with_special_code(mut self, index: SpecialCodeIndex, code: u8) -> Self {
        if let Some((_, [slot, ..])) = self.special_codes.split_at_mut_checked(index.index()) {
            *slot = code;
        }
        self
    }

    /// The speed of what comes in, `c_ispeed`, in bits a second; nought
    /// for the output's.
    #[must_use]
    pub const fn input_speed(&self) -> u32 {
        self.input_speed
    }

    /// The same settings with `speed` as the speed of what comes in.
    #[must_use]
    pub const fn with_input_speed(mut self, speed: u32) -> Self {
        self.input_speed = speed;
        self
    }

    /// The speed of what goes out, `c_ospeed`, in bits a second; nought
    /// hangs the line up.
    #[must_use]
    pub const fn output_speed(&self) -> u32 {
        self.output_speed
    }

    /// The same settings with `speed` as the speed of what goes out.
    #[must_use]
    pub const fn with_output_speed(mut self, speed: u32) -> Self {
        self.output_speed = speed;
        self
    }

    /// The same settings with both speeds `speed`, in bits a second.
    #[must_use]
    pub const fn with_speed(self, speed: u32) -> Self {
        self.with_input_speed(speed).with_output_speed(speed)
    }

    /// The same settings in raw mode, the bits `cfmakeraw(3)` names: every
    /// byte read as it comes, nothing shown and nothing processed -- no
    /// signal's character, no line's editing, no translation either way
    /// --, eight bits a character without parity; and, atomos's own, a read
    /// that returns once one byte is there (`VMIN` 1, `VTIME` 0), whatever
    /// the settings before said. The rest as they were.
    #[must_use]
    pub fn with_raw_mode(self) -> Self {
        let input = self.input_modes.difference(
            InputModes::IGNBRK
                | InputModes::BRKINT
                | InputModes::PARMRK
                | InputModes::ISTRIP
                | InputModes::INLCR
                | InputModes::IGNCR
                | InputModes::ICRNL
                | InputModes::IXON,
        );
        let local = self.local_modes.difference(
            LocalModes::ECHO
                | LocalModes::ECHONL
                | LocalModes::ICANON
                | LocalModes::ISIG
                | LocalModes::IEXTEN,
        );
        let control = self
            .control_modes
            .difference(ControlModes::CSIZE | ControlModes::PARENB)
            .union(ControlModes::CS8);
        self.with_input_modes(input)
            .with_output_modes(self.output_modes.difference(OutputModes::OPOST))
            .with_local_modes(local)
            .with_control_modes(control)
            .with_special_code(SpecialCodeIndex::Minimum, 1)
            .with_special_code(SpecialCodeIndex::Time, 0)
    }
}

/// When [`tcsetattr`] sets the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionalActions {
    /// `TCSANOW`: at once.
    Now,
    /// `TCSADRAIN`: once what was written is sent.
    Drain,
    /// `TCSAFLUSH`: once what was written is sent, what was typed and not
    /// read thrown away.
    Flush,
}

impl OptionalActions {
    /// The `ioctl` request that sets the settings when this says.
    const fn request(self) -> libc::Ioctl {
        match self {
            Self::Now => libc::TCSETS2,
            Self::Drain => libc::TCSETSW2,
            Self::Flush => libc::TCSETSF2,
        }
    }
}

/// Which of a terminal's queues [`tcflush`] throws away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueueSelector {
    /// `TCIFLUSH`: what was typed and not read.
    Input,
    /// `TCOFLUSH`: what was written and not sent.
    Output,
    /// `TCIOFLUSH`: both.
    Both,
}

impl QueueSelector {
    /// `TCFLSH`'s argument that names the queue.
    const fn selector(self) -> libc::c_int {
        match self {
            Self::Input => libc::TCIFLUSH,
            Self::Output => libc::TCOFLUSH,
            Self::Both => libc::TCIOFLUSH,
        }
    }
}

/// A terminal's size, `struct winsize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Winsize {
    /// Its rows.
    pub ws_row: u16,
    /// Its columns.
    pub ws_col: u16,
    /// Its width in pixels, nought where it is not known.
    pub ws_xpixel: u16,
    /// Its height in pixels, nought where it is not known.
    pub ws_ypixel: u16,
}

/// `tcgetattr(3)`, made as `ioctl(TCGETS2)`: a terminal's settings.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal.
pub fn tcgetattr(terminal: impl AsFd) -> Result<Termios, Errno> {
    raw::termios::tcgetattr(terminal.as_fd()).map(|raw| Termios::from_raw(&raw))
}

/// `tcsetattr(3)`, made as `ioctl(TCSETS2)`: a terminal's settings set,
/// when `when` says. The kernel takes what it can and answers success where
/// it took any of it: a caller that needs all of them reads them back.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal; [`Errno::INTR`] where a signal came while it waited to drain.
/// A process of a background group of the terminal's session is sent
/// `SIGTTOU` and stopped, unless it ignores or blocks that signal.
pub fn tcsetattr(
    terminal: impl AsFd,
    when: OptionalActions,
    settings: &Termios,
) -> Result<(), Errno> {
    raw::termios::tcsetattr(terminal.as_fd(), when.request(), &settings.to_raw())
}

/// `ioctl(TIOCGWINSZ)`: a terminal's size.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal.
pub fn tcgetwinsize(terminal: impl AsFd) -> Result<Winsize, Errno> {
    raw::termios::tcgetwinsize(terminal.as_fd()).map(|size| Winsize {
        ws_row: size.ws_row,
        ws_col: size.ws_col,
        ws_xpixel: size.ws_xpixel,
        ws_ypixel: size.ws_ypixel,
    })
}

/// `ioctl(TIOCSWINSZ)`: a terminal's size set; where it changed, the
/// terminal's foreground process group is sent `SIGWINCH`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal.
pub fn tcsetwinsize(terminal: impl AsFd, size: Winsize) -> Result<(), Errno> {
    let size = libc::winsize {
        ws_row: size.ws_row,
        ws_col: size.ws_col,
        ws_xpixel: size.ws_xpixel,
        ws_ypixel: size.ws_ypixel,
    };
    raw::termios::tcsetwinsize(terminal.as_fd(), size)
}

/// `tcgetpgrp(3)`: the terminal's foreground process group, the one whose
/// processes read from it and are sent its signals' characters; `None`
/// where it has none -- the terminal of no session, read on its
/// controlling side.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal, or a terminal's side that is not this process's controlling
/// terminal.
pub fn tcgetpgrp(terminal: impl AsFd) -> Result<Option<Pid>, Errno> {
    raw::termios::tcgetpgrp(terminal.as_fd()).map(Pid::from_raw)
}

/// `tcsetpgrp(3)`: `group` made the terminal's foreground process group --
/// a job given the terminal, or a shell taking it back.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a terminal that is not
/// this process's controlling terminal; [`Errno::PERM`] for a group of
/// another session, [`Errno::SRCH`] for no such group. A process of a
/// background group is sent `SIGTTOU` and stopped, unless it ignores or
/// blocks that signal: a shell taking the terminal back ignores it.
pub fn tcsetpgrp(terminal: impl AsFd, group: Pid) -> Result<(), Errno> {
    raw::termios::tcsetpgrp(terminal.as_fd(), group.as_raw_nonzero().get())
}

/// `tcgetsid(3)`: the session whose controlling terminal it is, by its
/// leader's ID.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal, or a terminal that controls no session or another than this
/// process's. [`Errno::INVAL`] for an ID no process has, which the kernel
/// never answers and no `Pid` holds.
pub fn tcgetsid(terminal: impl AsFd) -> Result<Pid, Errno> {
    raw::termios::tcgetsid(terminal.as_fd())
        .and_then(|leader| Pid::from_raw(leader).ok_or(Errno::INVAL))
}

/// `tcflush(3)`: what `queue` names thrown away.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal.
pub fn tcflush(terminal: impl AsFd, queue: QueueSelector) -> Result<(), Errno> {
    raw::termios::tcflush(terminal.as_fd(), queue.selector())
}

/// `tcdrain(3)`: returns once everything written to the terminal is sent.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// terminal; [`Errno::INTR`] where a signal came first.
pub fn tcdrain(terminal: impl AsFd) -> Result<(), Errno> {
    raw::termios::tcdrain(terminal.as_fd())
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::process::Stdio;

    use proptest::prelude::{any, prop, proptest};

    use super::{
        CODES, ControlModes, InputModes, LocalModes, OptionalActions, OutputModes, QueueSelector,
        SPEEDS, SpecialCodeIndex, Termios, Winsize,
    };
    use crate::Errno;
    use crate::process::Pid;

    /// A pseudo-terminal's two ends: the side a program reads as its
    /// terminal, and the controlling side.
    fn terminal() -> (OwnedFd, OwnedFd) {
        let (controller, side) = crate::raw::termios::pseudo_terminal();
        (side, controller)
    }

    /// The words GNU's `stty -a` says of the terminal `side`, run as a
    /// black box with the terminal as its standard input: each setting a
    /// word of its own, `;` taken off.
    fn stty(side: &OwnedFd, arguments: &[&str]) -> Vec<String> {
        let output = atomos_testkit::run::command("stty")
            .args(arguments)
            .stdin(Stdio::from(side.try_clone().expect("a copy")))
            .output()
            .expect("stty runs");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .expect("stty's words")
            .split_whitespace()
            .map(|word| word.trim_end_matches(';').to_owned())
            .collect()
    }

    /// The control characters' names in GNU's `stty -a`, each beside its
    /// index: every one Linux has.
    const STTY_NAMES: [(SpecialCodeIndex, &str); 17] = [
        (SpecialCodeIndex::Interrupt, "intr"),
        (SpecialCodeIndex::Quit, "quit"),
        (SpecialCodeIndex::Erase, "erase"),
        (SpecialCodeIndex::Kill, "kill"),
        (SpecialCodeIndex::EndOfFile, "eof"),
        (SpecialCodeIndex::Time, "time"),
        (SpecialCodeIndex::Minimum, "min"),
        (SpecialCodeIndex::Switch, "swtch"),
        (SpecialCodeIndex::Start, "start"),
        (SpecialCodeIndex::Stop, "stop"),
        (SpecialCodeIndex::Suspend, "susp"),
        (SpecialCodeIndex::EndOfLine, "eol"),
        (SpecialCodeIndex::Reprint, "rprnt"),
        (SpecialCodeIndex::Discard, "discard"),
        (SpecialCodeIndex::WordErase, "werase"),
        (SpecialCodeIndex::LiteralNext, "lnext"),
        (SpecialCodeIndex::EndOfLine2, "eol2"),
    ];

    /// What `stty -a` says a control character's value is: `= ^X` for a
    /// control code, the number for `min` and `time`.
    fn stty_value(words: &[String], name: &str) -> String {
        let at = words
            .iter()
            .position(|word| word == name)
            .expect("stty names the control character");
        assert_eq!(words.get(at + 1).map(String::as_str), Some("="));
        words.get(at + 2).cloned().expect("a value")
    }

    /// Verifies: REQ-SYSCALL-121, M24.63 (the whole termios, every mode group, speed and
    /// control character), REQ-SYSCALL-29 (each part changed by its
    /// method). Technique: equivalence partition, one setting
    /// of each mode group turned from its default, a speed with a code of
    /// its own, every control character given a value of its own.
    /// Oracle: GNU's `stty -a` as a black box, and termios(3)'s names.
    ///
    /// The settings are read into a `struct termios2` the kernel writes and
    /// set from one, through a borrowed descriptor.
    ///
    /// Verifies: SC-2, SC-4
    #[test]
    fn every_mode_group_speed_and_control_character_set_is_what_stty_reads() {
        let (side, _controller) = terminal();
        let was = super::tcgetattr(&side).expect("a terminal");
        let mut settings = was
            .with_input_modes(
                (was.input_modes() - InputModes::IXON) | InputModes::IXANY | InputModes::IUTF8,
            )
            .with_output_modes((was.output_modes() - OutputModes::OPOST) | OutputModes::ONOCR)
            .with_control_modes(was.control_modes() | ControlModes::CSTOPB | ControlModes::CLOCAL)
            .with_local_modes(
                (was.local_modes() - (LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG))
                    | LocalModes::TOSTOP,
            )
            .with_speed(115_200);
        // Each control character a letter of its own, Ctrl+A on; min and
        // time numbers.
        for (letter, (index, _)) in (1_u8..).zip(STTY_NAMES) {
            settings = settings.with_special_code(index, letter);
        }
        settings = settings
            .with_special_code(SpecialCodeIndex::Minimum, 3)
            .with_special_code(SpecialCodeIndex::Time, 7);
        assert_eq!(settings.special_code(SpecialCodeIndex::Interrupt), 1);
        assert_eq!(settings.line_discipline(), was.line_discipline());
        super::tcsetattr(&side, OptionalActions::Now, &settings).expect("set");
        assert_eq!(super::tcgetattr(&side), Ok(settings));
        let words = stty(&side, &["-a"]);
        for word in [
            "-ixon", "ixany", "iutf8", "-opost", "onocr", "cstopb", "clocal", "-echo", "-icanon",
            "-isig", "tostop", "115200",
        ] {
            assert!(words.iter().any(|said| said == word), "{word}: {words:?}");
        }
        for (letter, (index, name)) in (b'A'..).zip(STTY_NAMES) {
            let wanted = match index {
                SpecialCodeIndex::Minimum => "3".to_owned(),
                SpecialCodeIndex::Time => "7".to_owned(),
                _ => format!("^{}", char::from(letter)),
            };
            assert_eq!(stty_value(&words, name), wanted, "{name}");
        }
    }

    /// Verifies: REQ-SYSCALL-29. Technique: equivalence partition, one
    /// part of the settings at a time. Oracle: the method's name -- the one
    /// part it sets is read back, every other is as it was.
    #[test]
    fn each_part_is_changed_by_its_own_method_and_no_other_part() {
        let (side, _controller) = terminal();
        let was = super::tcgetattr(&side).expect("a terminal");
        let discipline = was.with_line_discipline(was.line_discipline() + 1);
        assert_eq!(discipline.line_discipline(), was.line_discipline() + 1);
        assert_eq!(discipline.with_line_discipline(was.line_discipline()), was);
        let input = was.with_input_speed(was.input_speed() + 1);
        assert_eq!(
            (input.input_speed(), input.output_speed()),
            (was.input_speed() + 1, was.output_speed())
        );
        let output = was.with_output_speed(was.output_speed() + 1);
        assert_eq!(
            (output.input_speed(), output.output_speed()),
            (was.input_speed(), was.output_speed() + 1)
        );
        assert_eq!(was.with_speed(9_600).input_speed(), 9_600);
        assert_eq!(was.with_speed(9_600).output_speed(), 9_600);
        let code = was.with_special_code(SpecialCodeIndex::Erase, 0x08);
        assert_eq!(code.special_code(SpecialCodeIndex::Erase), 0x08);
        assert_eq!(
            code.special_code(SpecialCodeIndex::Kill),
            was.special_code(SpecialCodeIndex::Kill)
        );
        assert_eq!(
            code.with_special_code(
                SpecialCodeIndex::Erase,
                was.special_code(SpecialCodeIndex::Erase)
            ),
            was
        );
    }

    /// The named bits of each mode group a pseudo-terminal keeps as they
    /// are set: every one of termios(3), but the character size, the
    /// parity and the receiver, which a pseudo-terminal sets itself.
    const INPUT: u32 = libc::IGNBRK
        | libc::BRKINT
        | libc::IGNPAR
        | libc::PARMRK
        | libc::INPCK
        | libc::ISTRIP
        | libc::INLCR
        | libc::IGNCR
        | libc::ICRNL
        | libc::IUCLC
        | libc::IXON
        | libc::IXANY
        | libc::IXOFF
        | libc::IMAXBEL
        | libc::IUTF8;
    const OUTPUT: u32 = libc::OPOST
        | libc::OLCUC
        | libc::ONLCR
        | libc::OCRNL
        | libc::ONOCR
        | libc::ONLRET
        | libc::OFILL
        | libc::OFDEL
        | libc::NLDLY
        | libc::CRDLY
        | libc::TABDLY
        | libc::BSDLY
        | libc::VTDLY
        | libc::FFDLY;
    const CONTROL: u32 =
        libc::CSTOPB | libc::PARODD | libc::HUPCL | libc::CLOCAL | libc::CRTSCTS | libc::CMSPAR;
    const LOCAL: u32 = libc::ISIG
        | libc::ICANON
        | libc::XCASE
        | libc::ECHO
        | libc::ECHOE
        | libc::ECHOK
        | libc::ECHONL
        | libc::NOFLSH
        | libc::TOSTOP
        | libc::ECHOCTL
        | libc::ECHOPRT
        | libc::ECHOKE
        | libc::FLUSHO
        | libc::PENDIN
        | libc::IEXTEN
        | libc::EXTPROC;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-121, M24.63 (the mode flags' round trip). Technique:
        /// property over every combination of each group's bits, every
        /// control character's value and speeds with a code of their own
        /// and without one. Oracle: termios(3) -- what is set is read back,
        /// an input speed of nought the output's.
        #[test]
        fn the_settings_set_are_the_settings_read_back(
            input in any::<u32>(),
            output in any::<u32>(),
            control in any::<u32>(),
            local in any::<u32>(),
            codes in prop::array::uniform17(any::<u8>()),
            output_speed in prop::sample::select(
                vec![50_u32, 9_600, 38_400, 115_200, 4_000_000, 12_345, 3_000_001],
            ),
            input_speed in prop::sample::select(vec![0_u32, 75, 57_600, 921_600, 31_250, 1_000_003]),
        ) {
            let (side, _controller) = terminal();
            let was = super::tcgetattr(&side).expect("a terminal");
            let mut settings = was
                .with_input_modes(InputModes::from_bits_retain(input & INPUT))
                .with_output_modes(OutputModes::from_bits_retain(output & OUTPUT))
                .with_control_modes(
                    (was.control_modes() - ControlModes::from_bits_retain(CONTROL))
                        | ControlModes::from_bits_retain(control & CONTROL),
                )
                .with_local_modes(LocalModes::from_bits_retain(local & LOCAL))
                .with_output_speed(output_speed)
                .with_input_speed(input_speed);
            for (index, code) in SpecialCodeIndex::ALL.into_iter().zip(codes) {
                settings = settings.with_special_code(index, code);
            }
            super::tcsetattr(&side, OptionalActions::Now, &settings).expect("set");
            let wanted = if input_speed == 0 {
                settings.with_input_speed(output_speed)
            } else {
                settings
            };
            proptest::prop_assert_eq!(super::tcgetattr(&side), Ok(wanted));
        }
    }

    /// The control side of `terminal` written `bytes`, which its side reads
    /// as typed.
    fn typed(controller: &OwnedFd, bytes: &[u8]) {
        std::fs::File::from(controller.try_clone().expect("a copy"))
            .write_all(bytes)
            .expect("typed");
    }

    /// What the side reads at once: one read of up to 16 bytes, which in
    /// raw mode returns once one byte is there.
    fn read(side: &OwnedFd) -> Vec<u8> {
        let mut bytes = [0; 16];
        let count = std::fs::File::from(side.try_clone().expect("a copy"))
            .read(&mut bytes)
            .expect("read");
        bytes.get(..count).expect("within").to_vec()
    }

    /// Verifies: M24.63 (`TCSADRAIN`, `TCSAFLUSH`, `tcflush`, `tcdrain`).
    /// Technique: state transition -- bytes typed, then thrown away or
    /// kept. Oracle: termios(3): a flush throws away what was typed and not
    /// read, and the byte typed after it is the next one read.
    #[test]
    fn what_was_typed_and_not_read_is_thrown_away_by_a_flush_alone() {
        let (side, controller) = terminal();
        let settings = super::tcgetattr(&side).expect("a terminal").with_raw_mode();
        super::tcsetattr(&side, OptionalActions::Drain, &settings).expect("raw");
        // Kept: read once it is there.
        typed(&controller, b"a");
        assert_eq!(read(&side), b"a");
        // A byte read proves the rest arrived; `TCIFLUSH` throws it away.
        typed(&controller, b"bcd");
        let first = {
            let mut byte = [0; 1];
            std::fs::File::from(side.try_clone().expect("a copy"))
                .read_exact(&mut byte)
                .expect("one byte");
            byte
        };
        assert_eq!(&first, b"b");
        super::tcflush(&side, QueueSelector::Input).expect("flushed");
        typed(&controller, b"e");
        assert_eq!(read(&side), b"e");
        // `TCSAFLUSH` throws it away too, as it sets the settings.
        typed(&controller, b"fg");
        let mut byte = [0; 1];
        std::fs::File::from(side.try_clone().expect("a copy"))
            .read_exact(&mut byte)
            .expect("one byte");
        super::tcsetattr(&side, OptionalActions::Flush, &settings).expect("set");
        typed(&controller, b"h");
        assert_eq!(read(&side), b"h");
        // Both queues, and what was written, drained.
        super::tcflush(&side, QueueSelector::Output).expect("output");
        super::tcflush(&side, QueueSelector::Both).expect("both");
        std::fs::File::from(side.try_clone().expect("a copy"))
            .write_all(b"out")
            .expect("written");
        super::tcdrain(&side).expect("drained");
    }

    /// Verifies: M24.63 (raw mode). Technique: equivalence partition, the
    /// default settings made raw. Oracle: cfmakeraw(3)'s bits, read by
    /// GNU's `stty -a` as a black box.
    #[test]
    fn raw_mode_turns_off_what_cfmakeraw_names_and_reads_a_byte_at_a_time() {
        let (side, _controller) = terminal();
        let was = super::tcgetattr(&side).expect("a terminal");
        let settings = was
            .with_input_modes(was.input_modes() | InputModes::IXOFF)
            .with_raw_mode();
        super::tcsetattr(&side, OptionalActions::Now, &settings).expect("raw");
        let words = stty(&side, &["-a"]);
        for word in [
            "-ignbrk", "-brkint", "-parmrk", "-istrip", "-inlcr", "-igncr", "-icrnl", "-ixon",
            "-opost", "-echo", "-echonl", "-icanon", "-isig", "-iexten", "cs8", "-parenb", "ixoff",
        ] {
            assert!(words.iter().any(|said| said == word), "{word}: {words:?}");
        }
        assert_eq!(stty_value(&words, "min"), "1");
        assert_eq!(stty_value(&words, "time"), "0");
    }

    /// Verifies: M24.63 (the window size). Technique: state transition, a
    /// size set and read back from the other side. Oracle: GNU's
    /// `stty size` as a black box, and `tty_ioctl(4)`.
    ///
    /// `TIOCSWINSZ` and `TIOCGWINSZ` are handed the `struct winsize` they
    /// are defined with.
    ///
    /// Verifies: SC-7
    #[test]
    fn a_size_set_on_one_side_is_read_on_the_other() {
        let (side, controller) = terminal();
        assert_eq!(
            super::tcgetwinsize(&side).map(|size| (size.ws_row, size.ws_col)),
            Ok((0, 0))
        );
        let wanted = Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 640,
            ws_ypixel: 480,
        };
        super::tcsetwinsize(&controller, wanted).expect("set");
        assert_eq!(super::tcgetwinsize(&side), Ok(wanted));
        assert_eq!(stty(&side, &["size"]), ["24", "80"]);
    }

    /// Verifies: M24.63. Technique: equivalence partition, the class of a
    /// descriptor that is no terminal, a file asked by each call. Oracle:
    /// termios(3) and `tty_ioctl(4)`: a file that is no terminal is
    /// answered `ENOTTY`.
    ///
    /// Each terminal request is made with its own argument even where the
    /// descriptor is refused.
    ///
    /// Verifies: SC-7
    #[test]
    fn a_file_is_no_terminal() {
        let file = std::fs::File::open("/proc/self/status").expect("a file");
        let not = Err(Errno::NOTTY);
        let (side, _controller) = terminal();
        let settings = super::tcgetattr(&side).expect("a terminal");
        let winsize = super::tcgetwinsize(&side).expect("a size");
        let group = Pid::from_raw(1).expect("init's");
        assert_eq!(super::tcgetattr(&file).map(drop), not);
        assert_eq!(
            super::tcsetattr(&file, OptionalActions::Now, &settings),
            not
        );
        assert_eq!(super::tcgetwinsize(&file).map(drop), not);
        assert_eq!(super::tcsetwinsize(&file, winsize), not);
        assert_eq!(super::tcgetpgrp(&file).map(drop), not);
        assert_eq!(super::tcsetpgrp(&file, group), not);
        assert_eq!(super::tcgetsid(&file).map(drop), not);
        assert_eq!(super::tcflush(&file, QueueSelector::Both), not);
        assert_eq!(super::tcdrain(&file), not);
    }

    /// Verifies: M24.63 (`tcgetpgrp`, `tcgetsid`, `tcsetpgrp`). Technique:
    /// state transition -- a terminal of no session, then the controlling
    /// terminal of a session util-linux's `setsid --ctty` makes. Oracle:
    /// tcgetpgrp(3), tcgetsid(3), `tty_ioctl(4)` and `/proc/<pid>/stat`'s
    /// session and foreground group (proc(5)).
    #[test]
    fn a_terminal_names_the_session_it_controls_and_its_foreground_group() {
        let (side, controller) = terminal();
        // No session's yet: no foreground group, no session; and none this
        // process may give it to, as it is not its controlling terminal.
        assert_eq!(super::tcgetpgrp(&controller), Ok(None));
        assert_eq!(super::tcgetsid(&controller), Err(Errno::NOTTY));
        let own = Pid::from_child(std::process::id()).expect("this process");
        assert_eq!(super::tcsetpgrp(&side, own), Err(Errno::NOTTY));
        // A session of its own, whose leader takes the terminal on its
        // standard input, says so once it has, and then waits.
        let mut leader = atomos_testkit::run::command("setsid")
            .args(["--ctty", "/bin/sh", "-c", "echo taken; exec sleep 60"])
            .stdin(Stdio::from(side.try_clone().expect("a copy")))
            .stdout(Stdio::piped())
            .spawn()
            .expect("started");
        let mut said = String::new();
        BufReader::new(leader.stdout.take().expect("its output"))
            .read_line(&mut said)
            .expect("read");
        assert_eq!(said, "taken\n");
        let pid = Pid::from_child(leader.id()).expect("its ID");
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", leader.id())).expect("stat");
        let fields: Vec<&str> = stat
            .rsplit_once(") ")
            .expect("after its name")
            .1
            .split(' ')
            .collect();
        // Fields 4 to 8 of proc(5): the parent, the group, the session, the
        // terminal and its foreground group, counted from the state.
        let field = |number: usize| fields.get(number - 3).copied().expect("a field");
        assert_eq!(field(6), leader.id().to_string(), "its own session");
        assert_eq!(field(8), leader.id().to_string(), "its own foreground");
        assert_eq!(super::tcgetsid(&controller), Ok(pid));
        assert_eq!(super::tcgetpgrp(&controller), Ok(Some(pid)));
        assert_eq!(super::tcsetpgrp(&side, own), Err(Errno::NOTTY));
        leader.kill().expect("killed");
        leader.wait().expect("waited");
    }

    /// Verifies: M24.63. Technique: exhaustive over every flag, index and
    /// speed code. Oracle: the kernel's UAPI headers, through linux-raw-sys.
    #[test]
    fn the_flags_indices_and_speeds_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (InputModes::IXON.bits(), kernel::IXON),
            (InputModes::IXOFF.bits(), kernel::IXOFF),
            (InputModes::IUTF8.bits(), kernel::IUTF8),
            (InputModes::IMAXBEL.bits(), kernel::IMAXBEL),
            (InputModes::IUCLC.bits(), kernel::IUCLC),
            (OutputModes::OPOST.bits(), kernel::OPOST),
            (OutputModes::TAB3.bits(), kernel::TAB3),
            (OutputModes::VTDLY.bits(), kernel::VTDLY),
            (OutputModes::FFDLY.bits(), kernel::FFDLY),
            (ControlModes::CSIZE.bits(), kernel::CSIZE),
            (ControlModes::CS8.bits(), kernel::CS8),
            (ControlModes::CRTSCTS.bits(), kernel::CRTSCTS),
            (ControlModes::CMSPAR.bits(), kernel::CMSPAR),
            (LocalModes::ECHO.bits(), kernel::ECHO),
            (LocalModes::ICANON.bits(), kernel::ICANON),
            (LocalModes::EXTPROC.bits(), kernel::EXTPROC),
            (LocalModes::TOSTOP.bits(), kernel::TOSTOP),
            (libc::CBAUD, kernel::CBAUD),
            (libc::CIBAUD, kernel::CIBAUD),
            (libc::BOTHER, kernel::BOTHER),
            (libc::IBSHIFT, kernel::IBSHIFT),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(u32::try_from(CODES), Ok(kernel::NCCS));
        let indices: Vec<usize> = SpecialCodeIndex::ALL
            .iter()
            .map(|index| index.index())
            .collect();
        assert_eq!(indices, (0..17).collect::<Vec<_>>());
        assert_eq!(
            [
                kernel::VINTR,
                kernel::VMIN,
                kernel::VTIME,
                kernel::VSWTC,
                kernel::VEOL2
            ],
            [0, 6, 5, 7, 16]
        );
        for (speed, code) in SPEEDS {
            assert_eq!(super::code(speed), code);
        }
        assert_eq!(super::code(12_345), kernel::BOTHER);
        assert_eq!(
            [SPEEDS[0].1, SPEEDS[13].1, SPEEDS[30].1],
            [kernel::B0, kernel::B9600, kernel::B4000000]
        );
        // Each `when` and each queue is the kernel's request and argument
        // that says it.
        assert_eq!(
            [
                OptionalActions::Now.request(),
                OptionalActions::Drain.request(),
                OptionalActions::Flush.request(),
            ],
            [
                libc::Ioctl::from(linux_raw_sys::ioctl::TCSETS2),
                libc::Ioctl::from(linux_raw_sys::ioctl::TCSETSW2),
                libc::Ioctl::from(linux_raw_sys::ioctl::TCSETSF2),
            ]
        );
        assert_eq!(
            [
                QueueSelector::Input.selector(),
                QueueSelector::Output.selector(),
                QueueSelector::Both.selector(),
            ]
            .map(i64::from),
            [kernel::TCIFLUSH, kernel::TCOFLUSH, kernel::TCIOFLUSH].map(i64::from)
        );
        assert_eq!(
            [libc::TCSETS2, libc::TCSETSW2, libc::TCSETSF2, libc::TCGETS2],
            [
                libc::Ioctl::from(linux_raw_sys::ioctl::TCSETS2),
                libc::Ioctl::from(linux_raw_sys::ioctl::TCSETSW2),
                libc::Ioctl::from(linux_raw_sys::ioctl::TCSETSF2),
                libc::Ioctl::from(linux_raw_sys::ioctl::TCGETS2)
            ]
        );
        // The speeds are their numbers alone: their codes are written from
        // them and read out of the control modes.
        let settings = super::tcgetattr(terminal().0).expect("a terminal");
        assert_eq!(Termios::from_raw(&settings.to_raw()), settings);
        assert!(
            !settings
                .control_modes()
                .intersects(ControlModes::from_bits_retain(libc::CBAUD | libc::CIBAUD))
        );
    }
}
