// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `number` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the 32-bit integers of the Reference's limits, and the grammar that
// admits only what a real's reading accepts, are atomos's own.

//! Numbers (PostScript Language Reference, third edition, section 3.2.3).
//!
//! ```text
//! integer = sign? digit+
//! real    = sign? (digit+ "." digit* | "." digit+) exponent?
//!         | sign? digit+ exponent
//! exponent = ("e" | "E") sign? digit+
//! radix   = base "#" digit-of-base+     (base 2 to 36, digits 0-9, A-Z, a-z)
//! sign    = "+" | "-"
//! ```
//!
//! A run of regular characters that matches none of these is an
//! executable name (section 3.2.5): `1e`, `-`, `16#`, `8#9` and `37#1`
//! are names. The limits are those of Appendix B, Table B.1, which
//! ISO 32000-2 (Annex C) repeats for PDF: an integer is 32 bits, and
//! "an integer whose value exceeds the implementation limit is converted
//! to a real" (section 3.2.3), so `2147483648` reads as a real. A radix
//! number is read as 32 unsigned bits whose pattern is the integer, so
//! `16#FFFFFFFF` is -1; one of more than 32 bits is a `limitcheck`
//! ([`Error::Range`]). A real is kept in double precision, as upstream
//! keeps it, and one beyond that range -- `1e400`, or 400 nines -- is a
//! `limitcheck` too.

use crate::postscript::error::Error;

/// A PostScript number: an integer or a real.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Number {
    /// An integer, 32 bits (Appendix B).
    Integer(i32),
    /// A real, kept in double precision.
    Real(f64),
}

impl Number {
    /// The number's value as a real.
    #[must_use]
    pub fn as_f64(self) -> f64 {
        match self {
            Self::Integer(value) => f64::from(value),
            Self::Real(value) => value,
        }
    }
}

/// Reads `token`, a run of regular characters at `offset`, as a number;
/// none where it is a name.
pub(crate) fn read(token: &[u8], offset: usize) -> Result<Option<Number>, Error> {
    let Ok(text) = std::str::from_utf8(token) else {
        return Ok(None);
    };
    if let Some((base, digits)) = text.split_once('#')
        && !base.is_empty()
        && base.bytes().all(|byte| byte.is_ascii_digit())
    {
        return read_radix(base, digits, offset);
    }
    if !is_decimal(token) {
        return Ok(None);
    }
    if text.contains(['.', 'e', 'E']) {
        return read_real(text, offset).map(Some);
    }
    // The grammar leaves only a range to fail on: past 32 bits, a real.
    match text.parse::<i32>() {
        Ok(value) => Ok(Some(Number::Integer(value))),
        Err(_) => read_real(text, offset).map(Some),
    }
}

/// Reads `base#digits`; none where the base is outside 2 to 36 or a digit
/// outside the base.
fn read_radix(base: &str, digits: &str, offset: usize) -> Result<Option<Number>, Error> {
    let Ok(base) = base.parse::<u32>() else {
        return Ok(None);
    };
    if !(2..=36).contains(&base)
        || digits.is_empty()
        || !digits.chars().all(|digit| digit.is_digit(base))
    {
        return Ok(None);
    }
    // Every digit is of the base, so only a value past 32 bits fails.
    u32::from_str_radix(digits, base)
        .map(|value| Some(Number::Integer(value.cast_signed())))
        .map_err(|_| Error::Range { offset })
}

/// Whether `token` matches the grammar of an integer or a real.
fn is_decimal(token: &[u8]) -> bool {
    let (mantissa, exponent) = split_once(unsigned(token), |byte| matches!(byte, b'e' | b'E'));
    let (whole, fraction) = split_once(mantissa, |byte| byte == b'.');
    let fraction = fraction.unwrap_or_default();
    let exponent_holds = exponent.is_none_or(|exponent| is_digits(unsigned(exponent)));
    (is_digits(whole) || is_digits(fraction))
        && whole.iter().chain(fraction).all(u8::is_ascii_digit)
        && exponent_holds
}

/// `bytes` without their sign, if they begin with one.
fn unsigned(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_prefix(b"+")
        .or_else(|| bytes.strip_prefix(b"-"))
        .unwrap_or(bytes)
}

/// Whether `bytes` are one or more decimal digits.
fn is_digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)
}

/// `bytes` before the first byte for which `holds` is true, and those
/// after it, if there is one.
fn split_once(bytes: &[u8], holds: impl Fn(u8) -> bool) -> (&[u8], Option<&[u8]>) {
    let mut parts = bytes.splitn(2, |&byte| holds(byte));
    (parts.next().unwrap_or_default(), parts.next())
}

/// Reads `text`, which matches the grammar of a number, as a real; a
/// `limitcheck` beyond double precision's range.
fn read_real(text: &str, offset: usize) -> Result<Number, Error> {
    // The grammar admits only what `f64`'s reading accepts, so a value
    // that is not finite is the one way to fail.
    match text.parse::<f64>() {
        Ok(value) if value.is_finite() => Ok(Number::Real(value)),
        _ => Err(Error::Range { offset }),
    }
}
