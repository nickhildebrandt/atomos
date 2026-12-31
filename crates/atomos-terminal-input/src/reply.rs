// SPDX-License-Identifier: Apache-2.0

//! What a program asks a terminal, and the terminal's replies, read where
//! its keys are read: a reply arrives in the same stream as the keys, and
//! one reader of the stream is the only place that can tell them apart.
//!
//! Each query is the sequence its specification gives (xterm's ctlseqs:
//! "Send Device Attributes (Primary DA)", "Request DEC private mode
//! (DECRQM)", "Device Status Report", "Operating System Commands" 11;
//! kitty's keyboard protocol, "Progressive enhancement"), and so is each
//! reply.

/// What a program that takes a terminal over -- a shell, a screen of
/// atomos-tui's -- writes at its start and after each program it ran:
/// first `ESC <` (ctlseqs, "VT52 Mode": "Exit VT52 mode"), which a
/// terminal in ANSI mode ignores, since in VT52 mode -- `CSI ? 2 l`, which
/// any program can write -- the terminal parses nothing that follows and
/// sends Up as `ESC A` and F1 as `ESC P`, read as Alt and `A` and as a
/// string; then S7C1T, `ESC SP F` (ctlseqs, "Controls beginning with
/// ESC": "7-bit controls"), so that the terminal answers in 7 bits again
/// where a
/// program before switched it to 8 (S8C1T or DECSCL); and xterm's mode
/// 1005 reset, `CSI ? 1005 l` (ctlseqs, "Extended coordinates"), whose
/// mouse values past 95 are characters of UTF-8 that no byte tells apart
/// from X10's values. The decoder reads 8-bit replies all the same, those
/// already on their way among them.
pub const TAKEOVER_RESET: &str = "\x1b<\x1b F\x1b[?1005l";

/// A question a program writes to its terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Query {
    /// What the terminal is, its primary device attributes (DA1, `CSI c`):
    /// asked last in a round, since nearly every terminal answers it, so
    /// that its reply closes the round.
    PrimaryAttributes,
    /// Whether the terminal has a DEC private mode, and whether it is set
    /// (DECRQM, `CSI ? n $ p`): 2026 synchronised output, 1004 focus, 1006
    /// SGR mouse, 2004 bracketed paste.
    Mode(u16),
    /// Which flags of kitty's keyboard protocol are on (`CSI ? u`); a
    /// terminal without the protocol does not answer.
    KeyboardFlags,
    /// The colour of the terminal's background (OSC 11 with `?`).
    Background,
    /// Where the cursor is (CPR, `CSI 6 n`).
    CursorPosition,
}

impl Query {
    /// The bytes the program writes to ask it.
    #[must_use]
    pub fn sequence(self) -> String {
        match self {
            Self::PrimaryAttributes => "\x1b[c".to_owned(),
            Self::Mode(mode) => format!("\x1b[?{mode}$p"),
            Self::KeyboardFlags => "\x1b[?u".to_owned(),
            Self::Background => "\x1b]11;?\x1b\\".to_owned(),
            Self::CursorPosition => "\x1b[6n".to_owned(),
        }
    }

    /// Whether `reply` answers this query.
    #[must_use]
    pub fn answered_by(self, reply: &Reply) -> bool {
        match (self, reply) {
            (Self::PrimaryAttributes, Reply::PrimaryAttributes(_))
            | (Self::KeyboardFlags, Reply::KeyboardFlags(_))
            | (Self::Background, Reply::Background(_))
            | (Self::CursorPosition, Reply::CursorPosition { .. }) => true,
            (Self::Mode(asked), Reply::Mode { mode, .. }) => asked == *mode,
            _ => false,
        }
    }
}

/// A terminal's reply to a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The primary device attributes (`CSI ? Ps ; ... c`): the terminal's
    /// class and the features it lists.
    PrimaryAttributes(Vec<u16>),
    /// A DEC private mode's state (DECRPM, `CSI ? mode ; state $ y`).
    Mode {
        /// The mode asked of.
        mode: u16,
        /// Its state.
        state: ModeState,
    },
    /// The flags of kitty's keyboard protocol that are on (`CSI ? flags
    /// u`): 1 disambiguates the Escape key and the keys held with a
    /// modifier.
    KeyboardFlags(u16),
    /// The background's colour (`OSC 11 ; rgb:r/g/b`).
    Background(Colour),
    /// The cursor's place (`CSI row ; column R`), counted from 0.
    CursorPosition {
        /// The row, from 0 at the top.
        row: u16,
        /// The column, from 0 at the left.
        column: u16,
    },
}

/// A mode's state as DECRPM reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeState {
    /// The terminal does not know the mode (0).
    Unknown,
    /// Set (1).
    Set,
    /// Reset (2).
    Reset,
    /// Set, and cannot be reset (3).
    PermanentlySet,
    /// Reset, and cannot be set (4).
    PermanentlyReset,
}

impl ModeState {
    /// The state DECRPM's number says, none for another number.
    pub(crate) const fn reported(number: u32) -> Option<Self> {
        match number {
            0 => Some(Self::Unknown),
            1 => Some(Self::Set),
            2 => Some(Self::Reset),
            3 => Some(Self::PermanentlySet),
            4 => Some(Self::PermanentlyReset),
            _ => None,
        }
    }
}

/// A colour as X11's `rgb:` form gives it, each channel scaled to 16 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colour {
    /// Red, 0 to 65,535.
    pub red: u16,
    /// Green.
    pub green: u16,
    /// Blue.
    pub blue: u16,
}

impl Colour {
    /// The colour of X11's `rgb:r/g/b` form, each of one to four
    /// hexadecimal digits scaled to its share of 65,535 (`XParseColor`): none
    /// for any other text.
    pub(crate) fn reported(text: &[u8]) -> Option<Self> {
        let channels = text.strip_prefix(b"rgb:")?;
        let mut parts = channels.split(|byte| *byte == b'/');
        let red = channel(parts.next()?)?;
        let green = channel(parts.next()?)?;
        let blue = channel(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self { red, green, blue })
    }
}

/// One channel of `rgb:`: one to four hexadecimal digits, scaled.
fn channel(digits: &[u8]) -> Option<u16> {
    if digits.is_empty() || digits.len() > 4 {
        return None;
    }
    let mut value: u32 = 0;
    for digit in digits {
        value = value * 16 + char::from(*digit).to_digit(16)?;
    }
    let largest = (1_u32 << (4 * digits.len())) - 1;
    u16::try_from(value * 65_535 / largest).ok()
}

#[cfg(test)]
mod tests {
    use super::{Colour, ModeState, Query, Reply, TAKEOVER_RESET};

    /// Verifies: REQ-CLI-294. Technique: partition. Oracle: specification
    /// (ctlseqs, "VT52 Mode": `ESC <`, "Exit VT52 mode", first, since in
    /// VT52 mode nothing after it is parsed; "Controls beginning with
    /// ESC": `ESC SP F`, S7C1T, "send C1 control characters as 7-bit
    /// sequences"; "Functions using CSI": `CSI ? 1005 l`, "Disable UTF-8
    /// Mouse Mode").
    #[test]
    fn the_takeover_s_reset_leaves_vt52_mode_then_is_s7c1t_and_1005_off() {
        assert_eq!(TAKEOVER_RESET, "\x1b\x3c\x1b\x20\x46\x1b\x5b\x3f1005\x6c");
    }

    /// Verifies: REQ-CLI-286. Technique: partition. Oracle: specification
    /// (ctlseqs' DA1, DECRQM, OSC 11 and CPR; kitty's flags query).
    #[test]
    fn each_query_is_the_sequence_its_specification_gives() {
        assert_eq!(Query::PrimaryAttributes.sequence(), "\x1b[c");
        assert_eq!(Query::Mode(2026).sequence(), "\x1b[?2026$p");
        assert_eq!(Query::KeyboardFlags.sequence(), "\x1b[?u");
        assert_eq!(Query::Background.sequence(), "\x1b]11;?\x1b\\");
        assert_eq!(Query::CursorPosition.sequence(), "\x1b[6n");
    }

    /// Verifies: REQ-CLI-286. Technique: decision-table. Oracle: specification
    /// (each reply answers its query and no other).
    #[test]
    fn a_query_is_answered_by_its_own_reply_alone() {
        let colour = Colour {
            red: 0,
            green: 0,
            blue: 0,
        };
        assert!(Query::PrimaryAttributes.answered_by(&Reply::PrimaryAttributes(vec![62])));
        assert!(Query::KeyboardFlags.answered_by(&Reply::KeyboardFlags(0)));
        assert!(Query::Background.answered_by(&Reply::Background(colour)));
        assert!(Query::CursorPosition.answered_by(&Reply::CursorPosition { row: 0, column: 0 }));
        assert!(Query::Mode(2026).answered_by(&Reply::Mode {
            mode: 2026,
            state: ModeState::Set,
        }));
        assert!(!Query::Mode(1004).answered_by(&Reply::Mode {
            mode: 2026,
            state: ModeState::Set,
        }));
        assert!(!Query::Background.answered_by(&Reply::KeyboardFlags(1)));
    }

    /// Verifies: REQ-CLI-286. Technique: boundary. Oracle: specification
    /// (ctlseqs' DECRPM states nought to four).
    #[test]
    fn decrpm_s_five_states_are_read_and_no_other() {
        assert_eq!(ModeState::reported(0), Some(ModeState::Unknown));
        assert_eq!(ModeState::reported(1), Some(ModeState::Set));
        assert_eq!(ModeState::reported(2), Some(ModeState::Reset));
        assert_eq!(ModeState::reported(3), Some(ModeState::PermanentlySet));
        assert_eq!(ModeState::reported(4), Some(ModeState::PermanentlyReset));
        assert_eq!(ModeState::reported(5), None);
    }

    /// Verifies: REQ-CLI-286. Technique: partition, boundary. Oracle:
    /// specification (`XParseColor`'s `rgb:` with one to four hex digits a
    /// channel).
    #[test]
    fn a_channel_of_any_width_is_scaled_to_sixteen_bits() {
        assert_eq!(
            Colour::reported(b"rgb:ffff/8080/0"),
            Some(Colour {
                red: 65_535,
                green: 0x8080,
                blue: 0,
            })
        );
        assert_eq!(
            Colour::reported(b"rgb:f/80/fff"),
            Some(Colour {
                red: 65_535,
                green: 0x8080,
                blue: 65_535,
            })
        );
    }

    /// Verifies: REQ-CLI-286. Technique: syntax. Oracle: specification
    /// (`XParseColor`'s `rgb:` form and no other).
    #[test]
    fn a_text_other_than_rgb_s_three_channels_is_no_colour() {
        for text in [
            &b"rgba:ffff/ffff/ffff/ffff"[..],
            b"rgb:ffff/ffff",
            b"rgb:ffff/ffff/ffff/ffff",
            b"rgb:fffff/0/0",
            b"rgb:/0/0",
            b"rgb:g/0/0",
            b"#ffffff",
        ] {
            assert_eq!(Colour::reported(text), None, "{text:?}");
        }
    }
}
