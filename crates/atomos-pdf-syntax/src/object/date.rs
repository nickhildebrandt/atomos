// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::date` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the public reading, a field out of its range refused
// rather than skipped, and the fields read without casts are atomos's own.

//! Dates (ISO 32000-2 section 7.9.4).
//!
//! A date is a string of the form `D:YYYYMMDDHHmmSSOHH'mm`: the prefix
//! `D:`, the year, then month, day, hour, minute and second, two digits
//! each, then the relation `O` of local time to UT -- `+` later, `-`
//! earlier, `Z` equal -- and the offset's hours and, after an apostrophe,
//! minutes. The prefix and the year are required; every other field may be
//! left out, but only together with all fields after it, and a field left
//! out is the earliest value (month and day 01, the time 00). A field
//! outside its range (a month 13, a minute 60) makes the string no date.
//!
//! PDF 1.7 wrote an apostrophe after the offset's minutes too
//! (`-08'00'`); it is read and ignored, as is anything after the date.

use core::ops::RangeInclusive;

use crate::object::Error;
use crate::reader::SyntaxReader;

/// A date and time with its offset from UT (section 7.9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime {
    /// The year, 0 to 9999.
    pub year: u16,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day, 1 to 31.
    pub day: u8,
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// The second, 0 to 59.
    pub second: u8,
    /// The offset's hours from UT, -23 to 23.
    pub utc_offset_hour: i8,
    /// The offset's minutes from UT, with the sign of the hours.
    pub utc_offset_minute: i8,
}

impl DateTime {
    /// The date `bytes` -- a date string's bytes -- hold.
    ///
    /// # Errors
    ///
    /// [`Error::Date`] at the first byte that breaks section 7.9.4's form,
    /// naming what should stand there.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = SyntaxReader::new(bytes);
        expect(&mut reader, "the prefix D:", |reader| {
            reader.forward_tag(b"D:")
        })?;
        let high = expect(&mut reader, "the year's four digits", two_digits)?;
        let low = expect(&mut reader, "the year's four digits", two_digits)?;
        // Two digits each, so the year is at most 9999.
        let year = u16::from(high) * 100 + u16::from(low);
        let month = field(&mut reader, 1..=12, 1, "a month from 01 to 12")?;
        let day = field(&mut reader, 1..=31, 1, "a day from 01 to 31")?;
        let hour = field(&mut reader, 0..=23, 0, "an hour from 00 to 23")?;
        let minute = field(&mut reader, 0..=59, 0, "a minute from 00 to 59")?;
        let second = field(&mut reader, 0..=59, 0, "a second from 00 to 59")?;
        let (utc_offset_hour, utc_offset_minute) = match reader.peek_byte() {
            Some(relation @ (b'+' | b'-' | b'Z')) => {
                reader.forward();
                let hours = field(&mut reader, 0..=23, 0, "the offset's hours from 00 to 23")?;
                let minutes = if reader.forward_tag(b"'").is_some() {
                    field(&mut reader, 0..=59, 0, "the offset's minutes from 00 to 59")?
                } else {
                    0
                };
                // Both at most 59, so each fits an i8 with either sign.
                let sign: i8 = if relation == b'-' { -1 } else { 1 };
                (
                    sign * i8::try_from(hours).unwrap_or(0),
                    sign * i8::try_from(minutes).unwrap_or(0),
                )
            }
            _ => (0, 0),
        };
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            utc_offset_hour,
            utc_offset_minute,
        })
    }
}

/// `read`'s answer at the reader, or the refusal that names `expected`
/// at the reader's place.
fn expect<'a, T>(
    reader: &mut SyntaxReader<'a>,
    expected: &'static str,
    read: impl FnOnce(&mut SyntaxReader<'a>) -> Option<T>,
) -> Result<T, Error> {
    let offset = reader.offset();
    read(reader).ok_or(Error::Date { offset, expected })
}

/// The two-digit field at the reader: `absent` where it is left out (no
/// digit follows), and a refusal that names `expected` where it is
/// present but out of `range`.
fn field(
    reader: &mut SyntaxReader<'_>,
    range: RangeInclusive<u8>,
    absent: u8,
    expected: &'static str,
) -> Result<u8, Error> {
    if !reader.peek_byte().is_some_and(|byte| byte.is_ascii_digit()) {
        return Ok(absent);
    }
    expect(reader, expected, |reader| {
        two_digits(reader).filter(|value| range.contains(value))
    })
}

/// Two decimal digits at the reader, as their value.
fn two_digits(reader: &mut SyntaxReader<'_>) -> Option<u8> {
    let tens = reader.eat(|byte| byte.is_ascii_digit())?;
    let units = reader.eat(|byte| byte.is_ascii_digit())?;
    Some((tens - b'0') * 10 + (units - b'0'))
}
