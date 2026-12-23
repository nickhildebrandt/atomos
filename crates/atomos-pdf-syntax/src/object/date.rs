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

use crate::reader::Reader;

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
    /// The date `bytes` -- a date string's bytes -- hold, where they are
    /// one.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        r.forward_tag(b"D:")?;
        let high = two_digits(&mut r)?;
        let low = two_digits(&mut r)?;
        let year = u16::from(high)
            .checked_mul(100)?
            .checked_add(u16::from(low))?;
        let month = field(&mut r, 1..=12, 1)?;
        let day = field(&mut r, 1..=31, 1)?;
        let hour = field(&mut r, 0..=23, 0)?;
        let minute = field(&mut r, 0..=59, 0)?;
        let second = field(&mut r, 0..=59, 0)?;
        let (utc_offset_hour, utc_offset_minute) = match r.read_byte() {
            Some(relation @ (b'+' | b'-' | b'Z')) => {
                let hours = field(&mut r, 0..=23, 0)?;
                let minutes = if r.forward_tag(b"'").is_some() {
                    field(&mut r, 0..=59, 0)?
                } else {
                    0
                };
                let sign = if relation == b'-' { -1 } else { 1 };
                (
                    i8::try_from(hours).ok()?.checked_mul(sign)?,
                    i8::try_from(minutes).ok()?.checked_mul(sign)?,
                )
            }
            _ => (0, 0),
        };
        Some(Self {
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

/// The two-digit field at `r`: `absent` where it is left out (no digit
/// follows), and none -- no date -- where it is present but out of
/// `range`.
fn field(r: &mut Reader<'_>, range: RangeInclusive<u8>, absent: u8) -> Option<u8> {
    if !r.peek_byte().is_some_and(|byte| byte.is_ascii_digit()) {
        return Some(absent);
    }
    let value = two_digits(r)?;
    range.contains(&value).then_some(value)
}

/// Two decimal digits at `r`, as their value.
fn two_digits(r: &mut Reader<'_>) -> Option<u8> {
    let tens = r.eat(|byte| byte.is_ascii_digit())?;
    let units = r.eat(|byte| byte.is_ascii_digit())?;
    (tens - b'0').checked_mul(10)?.checked_add(units - b'0')
}
