// SPDX-License-Identifier: Apache-2.0

//! An instant in UTC, to the second: when a list was issued and is to be
//! issued again, and from when a service had a status. Read from XML
//! Schema's `dateTime` as ETSI TS 119 612 writes it (clause 5.1.4: UTC,
//! `Z`; an offset is taken and turned into UTC), and written as RFC 3339's
//! `YYYY-MM-DDThh:mm:ssZ`.

use std::fmt;

/// The seconds of a day.
const DAY: i64 = 86_400;
/// The first instant written with a year of four digits: 0000-01-01T00:00:00Z.
const FIRST: i64 = -62_167_219_200;
/// The last: 9999-12-31T23:59:59Z.
const LAST: i64 = 253_402_300_799;

/// An instant: seconds since 1970-01-01T00:00:00Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(pub i64);

/// Why text is no instant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is no instant written as YYYY-MM-DDThh:mm:ss with Z or an offset")]
pub struct Malformed(pub String);

impl Instant {
    /// The instant `text` writes: `YYYY-MM-DDThh:mm:ss`, a fraction of a
    /// second (passed over), then `Z` or `+hh:mm`/`-hh:mm`.
    ///
    /// # Errors
    ///
    /// [`Malformed`], where it writes none, a date or a time that does not
    /// exist, an offset beyond XML Schema's 14 hours, or an instant whose
    /// year in UTC is not of four digits, which [`Instant`]'s text could
    /// not write back.
    pub fn parsed(text: &str) -> Result<Self, Malformed> {
        let malformed = || Malformed(text.chars().take(40).collect());
        let bytes = text.as_bytes();
        if bytes.len() < 20 || !text.is_ascii() {
            return Err(malformed());
        }
        let (stamp, rest) = text.split_at(19);
        let stamp = stamp.as_bytes();
        let shape = stamp.iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            _ => byte.is_ascii_digit(),
        });
        if !shape {
            return Err(malformed());
        }
        // Two digits at `at`, at most 99; four, the year's, at most 9999.
        let pair = |at: usize| (stamp[at] - b'0') * 10 + (stamp[at + 1] - b'0');
        let year = stamp[..4]
            .iter()
            .fold(0_i32, |sum, digit| sum * 10 + i32::from(digit - b'0'));
        let (month, day) = (pair(5), pair(8));
        let (hour, minute, second) = (
            i64::from(pair(11)),
            i64::from(pair(14)),
            i64::from(pair(17)),
        );
        let days = atomos_calendar::days_from_civil(year, month, day);
        // A date is one the day count gives back: the thirtieth of February
        // counts to March, the month 13 to the next year.
        if atomos_calendar::civil_from_days(days) != (i64::from(year), month, day)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(malformed());
        }
        let rest = match rest.strip_prefix('.') {
            Some(fraction) => {
                let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
                if digits == 0 {
                    return Err(malformed());
                }
                &fraction[digits..]
            }
            None => rest,
        };
        let offset = match rest.as_bytes() {
            b"Z" => 0,
            [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2]
                if [h1, h2, m1, m2].iter().all(|digit| digit.is_ascii_digit()) =>
            {
                let digit = |byte: &u8| i64::from(byte - b'0');
                let hours = digit(h1) * 10 + digit(h2);
                let minutes = digit(m1) * 10 + digit(m2);
                if hours * 60 + minutes > 14 * 60 || minutes > 59 {
                    return Err(malformed());
                }
                let offset = hours * 3600 + minutes * 60;
                if *sign == b'+' { offset } else { -offset }
            }
            _ => return Err(malformed()),
        };
        let instant = days * DAY + hour * 3600 + minute * 60 + second - offset;
        if !(FIRST..=LAST).contains(&instant) {
            return Err(malformed());
        }
        Ok(Self(instant))
    }
}

impl fmt::Display for Instant {
    /// RFC 3339 in UTC: `YYYY-MM-DDThh:mm:ssZ`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.0.div_euclid(DAY);
        let seconds = self.0.rem_euclid(DAY);
        let (year, month, day) = atomos_calendar::civil_from_days(days);
        write!(
            formatter,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            seconds / 3600,
            seconds % 3600 / 60,
            seconds % 60
        )
    }
}
