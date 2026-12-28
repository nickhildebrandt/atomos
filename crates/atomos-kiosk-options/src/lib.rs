// SPDX-License-Identifier: Apache-2.0

//! What a kiosk's configuration hands its compositor on the command line,
//! in the one form both take (roadmap M22.15): the administrator's key
//! chord, `Ctrl+Alt+F12` -- the grammar a kiosk's `administrator_key` is
//! read by in the configuration and its compositor's `--administrator-key`
//! by -- and the longest its screen may stay lit, the bound of
//! `blank_after` and of `--blank-after`. One place for both, so that what
//! the configuration accepts and what the compositor takes can never drift
//! apart (CONTRIBUTING §5: a format read in several places belongs in
//! exactly one).
//!
//! A chord's key is a function key, because it is the same key on every
//! layout: a letter's symbol is the layout's (`z` and `y` change places on a
//! German keyboard), and a chord that moved with the layout would be one an
//! administrator could not find. Two modifiers at least, so that no key a
//! person types into the kiosk's program is the chord by accident. Written
//! one way: the modifiers in the order of [`MODIFIERS`], each once, then the
//! function key, joined by `+` -- what [`Chord`]'s `Display` writes and
//! [`Chord::read`] reads, and nothing else; the compositor's command line
//! reads its `--administrator-key` by the same grammar, through
//! `atomos-arguments`' [`FromArgument`].

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fmt;

use atomos_arguments::{FromArgument, Unreadable};

/// The longest a kiosk's screen may stay lit with nobody touching the
/// machine before it blanks, in seconds: a day, past which a number is a
/// mistake rather than a decision. A kiosk that should never blank says
/// nothing.
pub const LONGEST_BLANK_AFTER_S: u64 = 86_400;

/// The modifiers a chord may hold, in the order it is written in.
pub const MODIFIERS: [&str; 4] = ["Ctrl", "Alt", "Shift", "Super"];

/// The highest function key a chord may name: `F12`, which every keyboard
/// has.
pub const LAST_FUNCTION_KEY: u8 = 12;

/// A key chord, as [`MODIFIERS`] and a function key make it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chord {
    /// Which of [`MODIFIERS`] are held, in their order.
    held: [bool; 4],
    /// The function key's number, 1 to [`LAST_FUNCTION_KEY`].
    function: u8,
}

/// Why a text was refused as a chord: it is not written as [`Chord`]'s
/// `Display` writes one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{written:?} is not {}", Chord::EXPECTED)]
pub struct Malformed {
    /// The text refused.
    pub written: String,
}

impl Chord {
    /// What a chord is, as a refusal says it.
    pub const EXPECTED: &'static str = "a key chord: two or more of Ctrl, Alt, Shift and Super, \
                                         in that order, and a function key from F1 to F12, \
                                         joined by + -- Ctrl+Alt+F12";

    /// The chord of the modifiers `held`, in the order of [`MODIFIERS`], and
    /// the function key `function`; none where it is no chord -- fewer than
    /// two modifiers, or a function key outside 1 to [`LAST_FUNCTION_KEY`].
    #[must_use]
    pub fn new(held: [bool; 4], function: u8) -> Option<Self> {
        let modifiers = held.iter().filter(|held| **held).count();
        (modifiers >= 2 && (1..=LAST_FUNCTION_KEY).contains(&function))
            .then_some(Self { held, function })
    }

    /// The modifiers held, in their written order.
    pub fn modifiers(self) -> impl Iterator<Item = &'static str> {
        MODIFIERS
            .into_iter()
            .zip(self.held)
            .filter_map(|(name, held)| held.then_some(name))
    }

    /// Which of [`MODIFIERS`] are held, in their order: `Ctrl`, `Alt`,
    /// `Shift`, `Super`.
    #[must_use]
    pub const fn held(self) -> [bool; 4] {
        self.held
    }

    /// The function key's number, 1 to [`LAST_FUNCTION_KEY`].
    #[must_use]
    pub const fn function(self) -> u8 {
        self.function
    }

    /// Read one from its text, written as [`fmt::Display`] writes it.
    ///
    /// # Errors
    ///
    /// [`Malformed`], naming the text, where it is written any other way.
    pub fn read(written: &str) -> Result<Self, Malformed> {
        let malformed = || Malformed {
            written: written.to_owned(),
        };
        let (modifiers, key) = written.rsplit_once('+').ok_or_else(malformed)?;
        let function = key
            .strip_prefix('F')
            .filter(|number| !number.starts_with('0'))
            .and_then(|number| number.parse::<u8>().ok())
            .ok_or_else(malformed)?;
        let mut held = [false; 4];
        let mut last = None;
        for modifier in modifiers.split('+') {
            let index = MODIFIERS
                .iter()
                .position(|name| *name == modifier)
                .ok_or_else(malformed)?;
            // Each once, in the written order.
            if last.is_some_and(|last| index <= last) {
                return Err(malformed());
            }
            held[index] = true;
            last = Some(index);
        }
        Self::new(held, function).ok_or_else(malformed)
    }
}

impl fmt::Display for Chord {
    /// The chord as it is written: its modifiers in their order, then its
    /// function key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for modifier in self.modifiers() {
            write!(formatter, "{modifier}+")?;
        }
        write!(formatter, "F{}", self.function)
    }
}

/// A chord given on a command line (the compositor's `--administrator-key
/// CHORD`): the text [`Chord::read`] reads, and nothing else -- a word that
/// is none, or no UTF-8, refused with what a chord is.
impl FromArgument for Chord {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|written| Self::read(written).ok())
            .ok_or_else(|| Unreadable::because(format!("not {}", Self::EXPECTED)))
    }
}
