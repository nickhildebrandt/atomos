// SPDX-License-Identifier: Apache-2.0

//! An instant in UTC, to the second: when a list was issued and is to be
//! issued again, and from when a service had a status. Read from XML
//! Schema's `dateTime` as ETSI TS 119 612 writes it (clause 5.1.4: UTC,
//! `Z`; an offset is taken and turned into UTC), and written as RFC 3339's
//! `YYYY-MM-DDThh:mm:ssZ`. The calendar is jiff's, the workspace's one
//! (decision 0107).

use std::fmt;

use jiff::SignedDuration;
use jiff::civil::DateTime;

/// 1970-01-01T00:00:00 on jiff's civil calendar, which an instant counts
/// its seconds from. The arithmetic is civil, `civil::DateTime`, never
/// jiff's `Timestamp`, whose range ends a day short of 9999's last second.
const EPOCH: DateTime = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
/// The seconds of 400 years of the Gregorian calendar, 146,097 days: its
/// period, after which every date recurs.
const PERIOD: i64 = 146_097 * 86_400;
/// The first instant written with a year of four digits: 0000-01-01T00:00:00Z.
const FIRST: i64 = -62_167_219_200;
/// The last: 9999-12-31T23:59:59Z.
const LAST: i64 = 253_402_300_799;

/// An instant: seconds since 1970-01-01T00:00:00Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(pub i64);

atomos_error::error! {
    /// Why text is no instant.
    #[error("`{0}` is no instant written as YYYY-MM-DDThh:mm:ss with Z or an offset")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed(pub String);
}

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
        let pair = |at: usize| ((stamp[at] - b'0') * 10 + (stamp[at + 1] - b'0')).cast_signed();
        let year = stamp[..4]
            .iter()
            .fold(0_i16, |sum, digit| sum * 10 + i16::from(digit - b'0'));
        // A date and a time of day jiff's calendar has: none for the
        // thirtieth of February, the month 13, the hour 24 or the second 60.
        let civil = DateTime::new(year, pair(5), pair(8), pair(11), pair(14), pair(17), 0)
            .map_err(|_| malformed())?;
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
        let instant = civil.duration_since(EPOCH).as_secs() - offset;
        if !(FIRST..=LAST).contains(&instant) {
            return Err(malformed());
        }
        Ok(Self(instant))
    }
}

impl fmt::Display for Instant {
    /// RFC 3339 in UTC: `YYYY-MM-DDThh:mm:ssZ`.
    ///
    /// Any `i64` of seconds is written, the four-digit years' and those
    /// beyond jiff's calendar alike: the instant is read whole `PERIOD`s
    /// later or earlier, within the 400 years from 1970, and its year that
    /// many periods earlier or later -- the calendar repeats itself so.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let periods = self.0.div_euclid(PERIOD);
        // From 1970 to 2369, which jiff's calendar has: never an error.
        let civil = EPOCH
            .checked_add(SignedDuration::from_secs(self.0.rem_euclid(PERIOD)))
            .map_err(|_| fmt::Error)?;
        write!(
            formatter,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            i64::from(civil.year()) + periods * 400,
            civil.month(),
            civil.day(),
            civil.hour(),
            civil.minute(),
            civil.second()
        )
    }
}
