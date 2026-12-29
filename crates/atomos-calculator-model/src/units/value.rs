// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-converter.vala`; ported to Rust, the engine's reader,
//! which says why a text failed.
//!
//! A value as a converter's entry writes it: a number of the entry's base,
//! in the person's notation, perhaps times pi (GNOME Calculator's
//! `MathConverter`, `src/math-converter.vala`, which read it with
//! `mp_set_from_string`).
//!
//! The reader was the program's, where it said a failure as the bare word
//! "Error" written into the other entry. Here it is the engine's, and it
//! says which way the text failed: [`Error`], each with its message.
//! A text longer than an expression an evaluation reads is refused, with
//! the bound every way into the display keeps ([`Limits::interactive`]).

use crate::budget::Limits;
use crate::number::{Number, literal};
use crate::text::{self, Text};

/// Pi, which a value may end in.
const PI: char = '\u{3c0}';

/// The minus sign.
const MINUS: &str = "\u{2212}";

/// The separator of digit groups in the bases other than ten, the
/// serialiser's narrow no-break space.
const NARROW_SPACE: char = '\u{202f}';

/// How the person writes numbers: their radix and the separator of their
/// digit groups, which the serialiser writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Notation {
    /// The radix.
    pub radix: char,
    /// The separator of digit groups in decimal.
    pub separator: char,
}

/// Why a converter's entry holds no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Error {
    /// The entry holds nothing but spaces and digit group separators: no
    /// value yet, and nothing to say.
    #[error("the entry is empty")]
    Empty,
    /// The text is longer than an expression an evaluation reads.
    #[error("the value is longer than an expression may be")]
    TooLong,
    /// The text is no number of the entry's base.
    #[error("the value is no number of its base")]
    Malformed,
}

impl Error {
    /// What the status line says of it; nothing for an empty entry.
    #[must_use]
    pub fn text(self) -> Option<Text> {
        match self {
            Self::Empty => None,
            Self::TooLong => Some(Text::of(text::VALUE_TOO_LONG)),
            Self::Malformed => Some(Text::of(text::VALUE_NOT_A_NUMBER)),
        }
    }
}

/// Whether a value of this many characters may be read: at most the
/// characters of an expression an evaluation reads. A paste asks it before
/// the entry takes the text in.
///
/// # Errors
///
/// [`Error::TooLong`] beyond the bound.
pub fn check_length(characters: usize) -> Result<(), Error> {
    if characters > Limits::interactive().input_characters {
        return Err(Error::TooLong);
    }
    Ok(())
}

/// Reads an entry's value: a number of `base` in `notation`, its digit
/// groups' separators read past, perhaps ending in pi -- alone, signed, or
/// times a factor.
///
/// # Errors
///
/// The entry is empty, too long, or no number of its base.
pub fn read(text: &str, notation: Notation, base: u32, precision: u32) -> Result<Number, Error> {
    check_length(text.chars().count())?;
    let text: String = text
        .trim()
        .chars()
        .filter(|&character| character != notation.separator && character != NARROW_SPACE)
        .map(|character| {
            if character == notation.radix {
                '.'
            } else {
                character
            }
        })
        .collect();
    if text.is_empty() {
        return Err(Error::Empty);
    }
    let number = |text: &str| literal::read(text, base, precision).map_err(|_| Error::Malformed);
    let Some(factor) = text.strip_suffix(PI) else {
        return number(&text);
    };
    let pi = Number::pi(precision);
    match factor {
        "" => Ok(pi),
        "-" | MINUS => Ok(pi.negate()),
        factor => number(factor).map(|factor| pi.multiply(&factor)),
    }
}
