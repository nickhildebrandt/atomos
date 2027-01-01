// SPDX-License-Identifier: Apache-2.0

//! A key as a terminal reports it: the key, the modifiers held with it, and
//! whether it went down, repeated or came up.
//!
//! The keys are those xterm's control sequences (ctlseqs, "PC-Style Function
//! Keys" and "VT220-Style Function Keys"), the Linux console's keymap
//! (`console_codes(4)`) and kitty's keyboard protocol (its table of
//! functional key codes) name. A key that types a character is that
//! character: what a terminal reports in its legacy form is the character
//! the layout gave, `A` for Shift and `a`, where kitty's protocol reports
//! the key's own, unshifted character with Shift held.

use std::fmt;
use std::ops::BitOr;

/// A key and what was held with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The key.
    pub code: KeyCode,
    /// The modifiers held with it.
    pub modifiers: Modifiers,
    /// Whether it went down, repeated or came up: a legacy sequence reports
    /// only the first.
    pub kind: Kind,
    /// The character the key gives with Shift, where kitty's protocol
    /// reports it (its flag 4, "report alternate keys").
    pub shifted: Option<char>,
    /// The character of the key in the standard PC-101 layout, where
    /// kitty's protocol reports it (flag 4): the same key whatever layout
    /// the person types in.
    pub base: Option<char>,
    /// The text the key typed, where kitty's protocol reports it (flag 16,
    /// "report associated text").
    pub text: Option<String>,
}

impl Key {
    /// A key pressed with `modifiers`, reported with nothing else.
    #[must_use]
    pub const fn pressed(code: KeyCode, modifiers: Modifiers) -> Self {
        Self {
            code,
            modifiers,
            kind: Kind::Press,
            shifted: None,
            base: None,
            text: None,
        }
    }

    /// The same key with `added` held as well: a legacy sequence's Escape
    /// in front of a key is Alt.
    #[must_use]
    pub(crate) fn with(mut self, added: Modifiers) -> Self {
        self.modifiers = self.modifiers | added;
        self
    }
}

/// Which key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyCode {
    /// A key that types a character: a letter, a digit, a mark, the space
    /// bar.
    Character(char),
    /// Enter (Return).
    Enter,
    /// Tab; Shift and Tab is this key with Shift.
    Tab,
    /// Backspace.
    Backspace,
    /// Escape.
    Escape,
    /// Insert.
    Insert,
    /// Delete.
    Delete,
    /// Home (the VT220's Find).
    Home,
    /// End (the VT220's Select).
    End,
    /// Page Up (the VT220's Prior).
    PageUp,
    /// Page Down (the VT220's Next).
    PageDown,
    /// The arrow up.
    Up,
    /// The arrow down.
    Down,
    /// The arrow left.
    Left,
    /// The arrow right.
    Right,
    /// The keypad's middle key with Num Lock off, xterm's "Begin".
    Begin,
    /// A function key, F1 to F35.
    Function(u8),
    /// A key of the keypad that the terminal reported as the keypad's own.
    Keypad(Keypad),
    /// Caps Lock.
    CapsLock,
    /// Scroll Lock.
    ScrollLock,
    /// Num Lock.
    NumLock,
    /// Print Screen.
    PrintScreen,
    /// Pause.
    Pause,
    /// The menu key.
    Menu,
    /// A key of media playback or volume.
    Media(Media),
    /// A modifier key itself, reported as a key (kitty's flag 8).
    Modifier(ModifierKey),
}

/// A key of the numeric keypad, where the terminal reports it apart from
/// the main keyboard's: in xterm's application keypad mode (DECKPAM) and in
/// kitty's protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Keypad {
    /// A digit, 0 to 9.
    Digit(u8),
    /// The decimal point.
    Decimal,
    /// `/`.
    Divide,
    /// `*`.
    Multiply,
    /// `-`.
    Subtract,
    /// `+`.
    Add,
    /// The keypad's Enter.
    Enter,
    /// `=`.
    Equal,
    /// The separator (`,` on a VT220's keypad).
    Separator,
    /// The space (xterm's `SS3 SP`).
    Space,
    /// The tab (xterm's `SS3 I`).
    Tab,
    /// The arrow left (4 with Num Lock off).
    Left,
    /// The arrow right (6).
    Right,
    /// The arrow up (8).
    Up,
    /// The arrow down (2).
    Down,
    /// Page Up (9).
    PageUp,
    /// Page Down (3).
    PageDown,
    /// Home (7).
    Home,
    /// End (1).
    End,
    /// Insert (0).
    Insert,
    /// Delete (the decimal point).
    Delete,
    /// The middle key (5).
    Begin,
}

/// A key of media playback or volume, as kitty's protocol names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Media {
    /// Play.
    Play,
    /// Pause.
    Pause,
    /// Play or pause.
    PlayPause,
    /// Play backwards.
    Reverse,
    /// Stop.
    Stop,
    /// Fast forward.
    FastForward,
    /// Rewind.
    Rewind,
    /// The next track.
    TrackNext,
    /// The previous track.
    TrackPrevious,
    /// Record.
    Record,
    /// The volume down.
    LowerVolume,
    /// The volume up.
    RaiseVolume,
    /// The sound off and on.
    MuteVolume,
}

/// A modifier key reported as a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModifierKey {
    /// The left Shift.
    LeftShift,
    /// The left Control.
    LeftControl,
    /// The left Alt.
    LeftAlt,
    /// The left Super.
    LeftSuper,
    /// The left Hyper.
    LeftHyper,
    /// The left Meta.
    LeftMeta,
    /// The right Shift.
    RightShift,
    /// The right Control.
    RightControl,
    /// The right Alt.
    RightAlt,
    /// The right Super.
    RightSuper,
    /// The right Hyper.
    RightHyper,
    /// The right Meta.
    RightMeta,
    /// ISO's third level (`AltGr`).
    IsoLevel3Shift,
    /// ISO's fifth level.
    IsoLevel5Shift,
}

/// Whether a key went down, repeated while held, or came up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The key went down.
    Press,
    /// The key repeated while held.
    Repeat,
    /// The key came up (kitty's flag 2 alone reports it).
    Release,
}

/// The modifiers held with a key, as one set.
///
/// The bits are xterm's and kitty's: the number a sequence carries is one
/// more than their sum (ctlseqs' table of "Code / Modifiers", kitty's
/// "Modifiers"). Shift, Alt and Control are the bits every terminal sends;
/// the fourth, xterm's "Meta", which xterm sends only under its
/// `alwaysUseMods` resource, kitty's protocol names Super, and this set
/// follows kitty's names for it and the four above it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Modifiers(u8);

impl Modifiers {
    /// Nothing held.
    pub const NONE: Self = Self(0);
    /// Shift.
    pub const SHIFT: Self = Self(1);
    /// Alt (Option).
    pub const ALT: Self = Self(2);
    /// Control.
    pub const CONTROL: Self = Self(4);
    /// Super (the Windows or Command key).
    pub const SUPER: Self = Self(8);
    /// Meta, as kitty's protocol tells it apart from Alt.
    pub const META: Self = Self(32);
    /// Caps Lock on.
    pub const CAPS_LOCK: Self = Self(64);
    /// Num Lock on.
    pub const NUM_LOCK: Self = Self(128);

    /// The words each modifier is written with in this set's `Debug`, in
    /// the order of their bits.
    const WORDS: [&'static str; 8] = [
        "SHIFT",
        "ALT",
        "CONTROL",
        "SUPER",
        "HYPER",
        "META",
        "CAPS_LOCK",
        "NUM_LOCK",
    ];

    /// Whether every modifier of `other` is held in this set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The set a sequence's modifier parameter says: one more than the
    /// bits' sum, 1 or nothing for none. A parameter of 0 or above 256 says
    /// no set.
    pub(crate) fn from_parameter(parameter: Option<u32>) -> Option<Self> {
        match parameter {
            None => Some(Self::NONE),
            Some(value @ 1..=256) => u8::try_from(value - 1).ok().map(Self),
            Some(_) => None,
        }
    }

    /// The set an SGR mouse report's button value holds: Shift at 4, Alt
    /// (xterm's "Meta") at 8, Control at 16 (ctlseqs, "Normal tracking
    /// mode").
    pub(crate) const fn from_mouse(value: u32) -> Self {
        let mut bits = 0;
        if value & 4 != 0 {
            bits |= Self::SHIFT.0;
        }
        if value & 8 != 0 {
            bits |= Self::ALT.0;
        }
        if value & 16 != 0 {
            bits |= Self::CONTROL.0;
        }
        Self(bits)
    }
}

impl BitOr for Modifiers {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl fmt::Debug for Modifiers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return formatter.write_str("NONE");
        }
        let mut first = true;
        for (bit, word) in Self::WORDS.iter().enumerate() {
            if self.0 & (1 << bit) != 0 {
                if !first {
                    formatter.write_str(" | ")?;
                }
                formatter.write_str(word)?;
                first = false;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Key, KeyCode, Kind, Modifiers};

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
    /// (xterm's and kitty's modifier parameter is one more than the bits of
    /// Shift, Alt, Control, Super, Hyper, Meta, Caps Lock and Num Lock).
    #[test]
    fn a_parameter_is_one_more_than_the_modifiers_bits() {
        assert_eq!(Modifiers::from_parameter(None), Some(Modifiers::NONE));
        assert_eq!(Modifiers::from_parameter(Some(1)), Some(Modifiers::NONE));
        assert_eq!(Modifiers::from_parameter(Some(2)), Some(Modifiers::SHIFT));
        assert_eq!(
            Modifiers::from_parameter(Some(8)),
            Some(Modifiers::SHIFT | Modifiers::ALT | Modifiers::CONTROL)
        );
        // Hyper's bit, which no caller tells apart and no constant names:
        // read as the others are.
        let hyper = Modifiers(16);
        assert_eq!(
            Modifiers::from_parameter(Some(256)),
            Some(
                Modifiers::SHIFT
                    | Modifiers::ALT
                    | Modifiers::CONTROL
                    | Modifiers::SUPER
                    | hyper
                    | Modifiers::META
                    | Modifiers::CAPS_LOCK
                    | Modifiers::NUM_LOCK
            )
        );
    }

    /// Verifies: REQ-CLI-289. Technique: boundary. Oracle: specification
    /// (nought and 257 are no parameter either protocol gives).
    #[test]
    fn a_parameter_of_nought_or_past_every_bit_says_no_set() {
        assert_eq!(Modifiers::from_parameter(Some(0)), None);
        assert_eq!(Modifiers::from_parameter(Some(257)), None);
    }

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
    /// (xterm's SGR mouse report: 4 Shift, 8 Alt, 16 Control).
    #[test]
    fn a_mouse_report_holds_shift_alt_and_control_at_its_own_bits() {
        assert_eq!(Modifiers::from_mouse(0), Modifiers::NONE);
        assert_eq!(Modifiers::from_mouse(4), Modifiers::SHIFT);
        assert_eq!(Modifiers::from_mouse(8), Modifiers::ALT);
        assert_eq!(Modifiers::from_mouse(16 | 32), Modifiers::CONTROL);
    }

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification (a
    /// set holds what was joined into it).
    #[test]
    fn a_set_contains_each_of_its_modifiers_and_none_other() {
        let held = Modifiers::SHIFT | Modifiers::CONTROL;
        assert!(held.contains(Modifiers::SHIFT));
        assert!(held.contains(Modifiers::NONE));
        assert!(!held.contains(Modifiers::ALT));
    }

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
    /// (the names of its modifiers, joined as Rust writes a union of
    /// flags).
    #[test]
    fn a_set_is_written_as_the_words_of_its_modifiers() {
        assert_eq!(format!("{:?}", Modifiers::NONE), "NONE");
        assert_eq!(
            format!("{:?}", Modifiers::SHIFT | Modifiers::NUM_LOCK),
            "SHIFT | NUM_LOCK"
        );
    }

    /// Verifies: REQ-CLI-285. Technique: partition. Oracle: specification (Alt
    /// before a key adds to its modifiers).
    #[test]
    fn a_key_with_another_modifier_keeps_those_it_had() {
        let key = Key::pressed(KeyCode::Up, Modifiers::SHIFT).with(Modifiers::ALT);
        assert_eq!(key.modifiers, Modifiers::SHIFT | Modifiers::ALT);
        assert_eq!(key.kind, Kind::Press);
    }
}
