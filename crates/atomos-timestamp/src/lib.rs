// SPDX-License-Identifier: Apache-2.0

//! An instant another writes, read once: RFC 3339's date-time (section
//! 5.6), with RFC 9557's suffix after it, by the grammar the two RFCs give,
//! before jiff, atomos's one time home (decision 0107, as amended
//! 2027-01-01), counts its days -- the one reader of an outside date-time
//! every crate reads one by (roadmap M3.422).
//!
//! - **The grammar first.** A year of four digits, a month, a day its month
//!   has, `T`, an hour 00 to 23, a minute, a second 00 to 60, a fraction of
//!   any length, and an offset `Z` or a sign, an hour 00 to 23, `:` and a
//!   minute -- `T` and `Z` in either case, as RFC 3339's ABNF reads them,
//!   and nothing else: no space for `T`, no offset of the hour alone
//!   (`+01`), without its colon (`+0100`), with seconds (`+01:00:30`) or of
//!   24 hours (`+24:00`), all of which jiff's own parser takes.
//! - **Days counted as dates.** The instant is the written date and time's
//!   span since 1970-01-01T00:00 on jiff's civil calendar, less the offset
//!   -- never through jiff's instant, whose range ends on 9999-12-30 at
//!   22:00 UTC, so that the end of 9999, which producers write for "never"
//!   (`9999-12-31T23:59:59Z`), is read as it is written, in
//!   [`DateTime::seconds`] and [`DateTime::system_time`]. Where a caller
//!   asks for jiff's [`jiff::Timestamp`], an instant past jiff's last is
//!   held at it ([`DateTime::timestamp`]), as decision 0107's amendment
//!   holds one: the latest instant jiff can hold.
//! - **The fraction to the nanosecond.** RFC 3339 bounds no fraction;
//!   digits past the ninth are dropped, the instant read being the last
//!   nanosecond at or before the one written.
//! - **A leap second** (`:60`) is taken only in the last minute of a
//!   month's last day in UTC, where RFC 3339 section 5.7 places it, and read
//!   as the last nanosecond of the second before it: an instant counted in
//!   seconds since 1970 has no second 60, and every instant of the leap
//!   second then orders after every one before it and before every one
//!   after it.
//! - **RFC 9557's suffix** (module `suffix`): a time zone in brackets, then
//!   tags `[key=value]`, read by the grammar of its section 4.1. An elective
//!   one is passed over, the offset deciding the instant (section 3.3); a
//!   critical one (`[!...]`) is acted on -- a time zone this machine's tz
//!   database does not hold, or whose offset at the instant, to the nearest
//!   minute, is not the offset written, refused (section 3.4), a calendar
//!   other than the Gregorian refused, a key atomos does not act on
//!   refused, a key written again with another value refused -- and an
//!   experimental key (`_...`) refused wherever it stands (section 3.2).
//!   [`DateTime::has_suffix`] says whether one was written, for a caller
//!   that takes RFC 3339's form alone.
//!
//! ```
//! let never = atomos_timestamp::read("9999-12-31T23:59:59Z")?;
//! assert_eq!(never.seconds(), 253_402_300_799);
//! let moment = atomos_timestamp::read("1996-12-19T16:39:57-08:00[America/Los_Angeles]")?;
//! assert_eq!(moment.seconds(), 851_042_397);
//! assert!(moment.has_suffix());
//! assert!(atomos_timestamp::read("2026-07-01T00:00:00+01").is_err());
//! # Ok::<(), atomos_timestamp::Refusal>(())
//! ```

#![forbid(unsafe_code)]

mod suffix;

use std::fmt;
use std::time::{Duration, SystemTime};

/// 1970-01-01T00:00, from which an instant's seconds are counted, on
/// jiff's civil calendar.
const EPOCH: jiff::civil::DateTime = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);

/// The instant a date-time names, as [`read`] read it. Two compare by their
/// instant, and at the same instant one without a suffix before one with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateTime {
    /// Seconds since 1970-01-01T00:00:00Z, counted as dates.
    seconds: i64,
    /// The nanosecond within that second.
    nanosecond: u32,
    /// Whether RFC 9557's suffix was written.
    suffixed: bool,
}

impl DateTime {
    /// The instant's whole seconds since 1970-01-01T00:00:00Z, negative
    /// before it: the written date and time's span since then on jiff's
    /// civil calendar, less the offset.
    #[must_use]
    pub fn seconds(self) -> i64 {
        self.seconds
    }

    /// The nanosecond within [`Self::seconds`]'s second, 0 to 999,999,999.
    #[must_use]
    pub fn nanosecond(self) -> u32 {
        self.nanosecond
    }

    /// The instant as the standard library keeps one, whole: every instant
    /// RFC 3339 writes lies within its range.
    #[must_use]
    pub fn system_time(self) -> SystemTime {
        let whole = Duration::from_secs(self.seconds.unsigned_abs());
        let within = Duration::from_nanos(u64::from(self.nanosecond));
        if self.seconds < 0 {
            SystemTime::UNIX_EPOCH - whole + within
        } else {
            SystemTime::UNIX_EPOCH + whole + within
        }
    }

    /// The instant as jiff keeps one, held at jiff's last instant,
    /// 9999-12-30T22:00:00.999999999Z, where it is past it: the latest
    /// instant jiff can hold (decision 0107's amendment). Every instant RFC
    /// 3339 writes is after jiff's first.
    #[must_use]
    pub fn timestamp(self) -> jiff::Timestamp {
        let nanosecond = i32::try_from(self.nanosecond).unwrap_or_default();
        jiff::Timestamp::new(self.seconds, nanosecond).unwrap_or(jiff::Timestamp::MAX)
    }

    /// The day the instant falls on in UTC, counted from 1970-01-01 as
    /// dates, held at jiff's last date, 9999-12-31, where it is past it --
    /// an instant written at a negative offset late on 9999-12-31 is one.
    #[must_use]
    pub fn utc_date(self) -> jiff::civil::Date {
        utc(self.seconds).map_or(jiff::civil::Date::MAX, jiff::civil::DateTime::date)
    }

    /// Whether the text wrote RFC 9557's suffix after RFC 3339's form.
    #[must_use]
    pub fn has_suffix(self) -> bool {
        self.suffixed
    }
}

/// The date and time in UTC `seconds` after 1970-01-01T00:00, by jiff's
/// civil calendar, whose range -- unlike its instant's -- holds the whole of
/// 9999; none past it.
fn utc(seconds: i64) -> Option<jiff::civil::DateTime> {
    EPOCH
        .checked_add(jiff::SignedDuration::from_secs(seconds))
        .ok()
}

/// Why a text is no date-time [`read`] takes, and where.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a date-time of RFC 3339 or RFC 9557: {why}, at character {at}")]
pub struct Refusal {
    /// The character it was refused at, counted from 1.
    at: usize,
    /// Why.
    why: Why,
}

impl Refusal {
    /// The character it was refused at, counted from 1.
    #[must_use]
    pub fn at(&self) -> usize {
        self.at
    }

    /// Why.
    #[must_use]
    pub fn why(&self) -> &Why {
        &self.why
    }
}

/// Why a text is no date-time [`read`] takes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// Another character, or the end, where the grammar has this part.
    #[error("expected {0}")]
    Expected(Part),
    /// A day its month does not have (RFC 3339 section 5.7).
    #[error("a day its month does not have")]
    NoSuchDay,
    /// A second 60 outside the last minute of a month's last day in UTC
    /// (RFC 3339 section 5.7).
    #[error("a leap second, :60, outside the last minute of a month's last day in UTC")]
    LeapSecond,
    /// An experimental suffix key, `_...`, which RFC 9557 section 3.2 has
    /// refused outside its experiment.
    #[error("an experimental suffix key, which is refused outside its experiment (RFC 9557 3.2)")]
    Experimental,
    /// A critical suffix tag whose key atomos does not act on (RFC 9557
    /// section 3.3).
    #[error("a critical suffix tag whose key atomos does not act on (RFC 9557 3.3)")]
    CriticalKey,
    /// A critical calendar other than the Gregorian, which atomos does not
    /// present (RFC 9557 section 5).
    #[error(
        "a critical calendar other than the Gregorian, which atomos does not present (RFC 9557 5)"
    )]
    CriticalCalendar,
    /// A key written again with another value, one of them critical (RFC
    /// 9557 section 3.3).
    #[error("a key written again with another value, one of them critical (RFC 9557 3.3)")]
    CriticalRepeated,
    /// A critical time zone this machine's tz database does not hold (RFC
    /// 9557 sections 3.3 and 4.1).
    #[error("a critical time zone this machine's time zone database does not hold (RFC 9557 4.1)")]
    CriticalUnknownZone,
    /// A critical time zone whose offset at the instant, to the nearest
    /// minute, is not the one written (RFC 9557 section 3.4).
    #[error(
        "a critical time zone whose offset at the instant, {zone}, is not the offset written, \
         {written} (RFC 9557 3.4)"
    )]
    CriticalInconsistentZone {
        /// The zone's offset at the instant to the nearest minute, as RFC
        /// 3339 writes one.
        zone: String,
        /// The offset written.
        written: String,
    },
}

/// A part of the grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The year, four digits.
    Year,
    /// `-` between the date's parts.
    Hyphen,
    /// The month, 01 to 12.
    Month,
    /// The day, two digits.
    Day,
    /// `T` or `t` between the date and the time.
    TimeSeparator,
    /// The hour, 00 to 23.
    Hour,
    /// `:` between the time's parts.
    Colon,
    /// The minute, 00 to 59.
    Minute,
    /// The second, 00 to 60.
    Second,
    /// A digit of the fraction after its point.
    Fraction,
    /// The offset: `Z`, `z` or a sign.
    Offset,
    /// An offset's hour, 00 to 23.
    OffsetHour,
    /// An offset's minute, 00 to 59.
    OffsetMinute,
    /// The end, or RFC 9557's suffix.
    SuffixOrEnd,
    /// A time zone's name or offset, in RFC 9557's grammar.
    TimeZone,
    /// A suffix tag, `key=value`, where a time zone may no longer stand.
    Tag,
    /// `]` after a suffix's time zone or tag.
    Bracket,
}

impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Year => "a year of four digits",
            Self::Hyphen => "`-`",
            Self::Month => "a month, 01 to 12",
            Self::Day => "a day of two digits",
            Self::TimeSeparator => "`T`",
            Self::Hour => "an hour, 00 to 23",
            Self::Colon => "`:`",
            Self::Minute => "a minute, 00 to 59",
            Self::Second => "a second, 00 to 60",
            Self::Fraction => "a digit after the point",
            Self::Offset => "an offset, `Z` or `+` or `-`",
            Self::OffsetHour => "an offset's hour, 00 to 23",
            Self::OffsetMinute => "an offset's minute, 00 to 59",
            Self::SuffixOrEnd => "the end, or a suffix in brackets (RFC 9557)",
            Self::TimeZone => "a time zone's name or offset (RFC 9557 4.1)",
            Self::Tag => "a suffix tag, a key of small letters, `=` and a value (RFC 9557 4.1)",
            Self::Bracket => "`]`",
        })
    }
}

/// The offset a date-time writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Offset {
    /// `Z` or `-00:00`: the instant is known in UTC, the local offset is
    /// not (RFC 9557 section 2).
    Unknown,
    /// A numeric offset, `+00:00` among them: local time less UTC, in
    /// minutes.
    Local(i32),
}

/// A numeric offset of `minutes` as RFC 3339 writes it: `+01:00`, `-05:30`.
fn written_offset(minutes: i32) -> String {
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.unsigned_abs();
    format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

/// A place in the text being read.
struct Cursor<'a> {
    /// The text.
    text: &'a str,
    /// The byte the next part begins at.
    at: usize,
}

impl Cursor<'_> {
    /// A refusal at byte `at`, for `why`.
    fn refused(&self, at: usize, why: Why) -> Refusal {
        let before = self.text.get(..at).map_or(at, |text| text.chars().count());
        Refusal {
            at: before + 1,
            why,
        }
    }

    /// The byte at the cursor, where the text has one.
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    /// `width` digits as a number, within `range`, refused as `part`.
    fn number(
        &mut self,
        width: usize,
        range: &std::ops::RangeInclusive<u32>,
        part: Part,
    ) -> Result<u32, Refusal> {
        let start = self.at;
        let digits = self
            .text
            .as_bytes()
            .get(start..start + width)
            .filter(|digits| digits.iter().all(u8::is_ascii_digit))
            .ok_or_else(|| self.refused(start, Why::Expected(part)))?;
        let number = digits
            .iter()
            .fold(0, |number, digit| number * 10 + u32::from(digit - b'0'));
        if !range.contains(&number) {
            return Err(self.refused(start, Why::Expected(part)));
        }
        self.at += width;
        Ok(number)
    }

    /// One of `bytes`, refused as `part`.
    fn one_of(&mut self, bytes: &[u8], part: Part) -> Result<u8, Refusal> {
        match self.peek() {
            Some(byte) if bytes.contains(&byte) => {
                self.at += 1;
                Ok(byte)
            }
            _ => Err(self.refused(self.at, Why::Expected(part))),
        }
    }

    /// A numeric offset after its sign: an hour 00 to 23, `:` and a minute
    /// 00 to 59, in minutes, negative after `-`.
    fn numeric_offset(&mut self, sign: u8) -> Result<i32, Refusal> {
        let hour = self.number(2, &(0..=23), Part::OffsetHour)?;
        self.one_of(b":", Part::Colon)?;
        let minute = self.number(2, &(0..=59), Part::OffsetMinute)?;
        let minutes = i32::try_from(hour * 60 + minute).unwrap_or_default();
        Ok(if sign == b'-' { -minutes } else { minutes })
    }
}

/// The date-time `text` writes, read by RFC 3339's grammar (section 5.6)
/// and RFC 9557's suffix after it (section 4.1), each part as the module's
/// documentation says.
///
/// # Errors
///
/// [`Refusal`] at the first character the grammar does not take there, at
/// a day its month lacks, a leap second out of its place, or at the suffix
/// a critical flag or an experimental key refuses.
pub fn read(text: &str) -> Result<DateTime, Refusal> {
    let mut cursor = Cursor { text, at: 0 };
    let year = cursor.number(4, &(0..=9999), Part::Year)?;
    cursor.one_of(b"-", Part::Hyphen)?;
    let month = cursor.number(2, &(1..=12), Part::Month)?;
    cursor.one_of(b"-", Part::Hyphen)?;
    let day_at = cursor.at;
    let day = cursor.number(2, &(1..=31), Part::Day)?;
    let date = jiff::civil::Date::new(
        i16::try_from(year).unwrap_or_default(),
        i8::try_from(month).unwrap_or_default(),
        i8::try_from(day).unwrap_or_default(),
    )
    .map_err(|_| cursor.refused(day_at, Why::NoSuchDay))?;
    cursor.one_of(b"Tt", Part::TimeSeparator)?;
    let hour = cursor.number(2, &(0..=23), Part::Hour)?;
    cursor.one_of(b":", Part::Colon)?;
    let minute = cursor.number(2, &(0..=59), Part::Minute)?;
    cursor.one_of(b":", Part::Colon)?;
    let second_at = cursor.at;
    let second = cursor.number(2, &(0..=60), Part::Second)?;
    let mut nanosecond = 0;
    if cursor.peek() == Some(b'.') {
        cursor.at += 1;
        let digits: Vec<u8> = cursor.text.as_bytes()[cursor.at..]
            .iter()
            .copied()
            .take_while(u8::is_ascii_digit)
            .collect();
        if digits.is_empty() {
            return Err(cursor.refused(cursor.at, Why::Expected(Part::Fraction)));
        }
        cursor.at += digits.len();
        nanosecond = digits
            .iter()
            .chain(std::iter::repeat(&b'0'))
            .take(9)
            .fold(0, |number, digit| number * 10 + u32::from(digit - b'0'));
    }
    let offset = match cursor.one_of(b"Zz+-", Part::Offset)? {
        b'Z' | b'z' => Offset::Unknown,
        sign => match cursor.numeric_offset(sign)? {
            0 if sign == b'-' => Offset::Unknown,
            minutes => Offset::Local(minutes),
        },
    };
    let local_minutes = match offset {
        Offset::Unknown => 0,
        Offset::Local(minutes) => i64::from(minutes),
    };
    let small = |number: u32| i8::try_from(number).unwrap_or_default();
    let local = date.at(small(hour), small(minute), small(second.min(59)), 0);
    let seconds = local.duration_since(EPOCH).as_secs() - local_minutes * 60;
    if second == 60 {
        // Past 9999 in UTC no time of day is 23:59:59: an offset is less
        // than a day.
        let last_second = utc(seconds).is_some_and(|utc| {
            utc.time() == jiff::civil::time(23, 59, 59, 0) && utc.day() == utc.days_in_month()
        });
        if !last_second {
            return Err(cursor.refused(second_at, Why::LeapSecond));
        }
        nanosecond = 999_999_999;
    }
    let instant = DateTime {
        seconds,
        nanosecond,
        suffixed: false,
    };
    let suffixed = suffix::acted(&mut cursor, instant.timestamp(), offset)?;
    Ok(DateTime {
        suffixed,
        ..instant
    })
}
