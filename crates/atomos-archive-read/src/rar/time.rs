// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0 by Josh Lambert, under the 2-clause BSD licence
// (its notice is in this crate's ATTRIBUTION.md). Adopted and changed for
// atomos as decision 0339 records.

//! File times as RAR stores them: MS-DOS local times (RAR 4), Unix seconds or Windows FILETIME
//! (RAR 5, UTC), each made a date and time or an instant of jiff's, atomos's one calendar
//! (decision 0107): nothing here counts a day.

use atomos_archive::zip::Civil;
use jiff::civil::DateTime;
use jiff::tz::Offset;
use jiff::{SignedDuration, Span, Timestamp};

/// When an entry was modified, created or accessed, as its archive says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Time {
    /// An instant, as RAR 5 stores one: Unix seconds or a Windows FILETIME,
    /// in UTC.
    Utc(Timestamp),
    /// A date and a time on the clock of the computer that made the
    /// archive, as RAR 4 stores one in MS-DOS's form: the archive does not
    /// record that clock's time zone.
    Local(DateTime),
}

impl Time {
    /// The instant `seconds` after 1970-01-01 UTC and `nanosecond` more,
    /// held below a second, as RAR 5 stores one: none beyond jiff's
    /// instants, the years -9999 to 9999.
    pub(crate) fn from_unix(seconds: i64, nanosecond: u32) -> Option<Self> {
        let nanosecond = i32::try_from(nanosecond.min(999_999_999)).ok()?;
        Timestamp::new(seconds, nanosecond).ok().map(Self::Utc)
    }

    /// The MS-DOS date and time `packed` (two seconds' resolution, local
    /// time), as RAR 4 stores them. Read as libarchive's `get_time` reads
    /// them, by C's `mktime`: a field beyond its range is carried over into
    /// the next -- month 0 is December of the year before, day 0 the last day
    /// of the month before, hour 24 the next day's first.
    pub(crate) fn from_dos(packed: u32) -> Option<Self> {
        Self::from_dos_finer(packed, SignedDuration::ZERO)
    }

    /// The MS-DOS date and time `packed`, as [`Time::from_dos`] reads it,
    /// and `finer` later: what RAR 4's extended time adds to it, its odd
    /// second and its hundreds of nanoseconds.
    pub(crate) fn from_dos_finer(packed: u32, finer: SignedDuration) -> Option<Self> {
        let [date_high, date_low, time_high, time_low] = packed.to_be_bytes();
        let fields = Civil::packed(
            u16::from_be_bytes([date_high, date_low]),
            u16::from_be_bytes([time_high, time_low]),
        );
        // Each field is added by itself, in mktime's order, the larger
        // first: a span of jiff's has one sign, and a month or a day may
        // be one before its first.
        DateTime::new(i16::try_from(fields.year).ok()?, 1, 1, 0, 0, 0, 0)
            .and_then(|year| year.checked_add(Span::new().months(i64::from(fields.month) - 1)))
            .and_then(|month| month.checked_add(Span::new().days(i64::from(fields.day) - 1)))
            .and_then(|day| {
                day.checked_add(
                    Span::new()
                        .hours(fields.hour)
                        .minutes(fields.minute)
                        .seconds(fields.second),
                )
            })
            .and_then(|second| second.checked_add(finer))
            .ok()
            .map(Self::Local)
    }

    /// The Windows FILETIME `intervals`, 100-nanosecond intervals since
    /// 1601-01-01 UTC: none past jiff's last instant, 9999-12-30T22:00Z.
    pub(crate) fn from_filetime(intervals: u64) -> Option<Self> {
        /// The first moment a FILETIME counts from.
        const FIRST: DateTime = jiff::civil::date(1601, 1, 1).at(0, 0, 0, 0);
        let since = SignedDuration::new(
            i64::try_from(intervals / 10_000_000).ok()?,
            i32::try_from(intervals % 10_000_000 * 100).ok()?,
        );
        let civil = FIRST.checked_add(since).ok()?;
        Offset::UTC.to_timestamp(civil).ok().map(Self::Utc)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use atomos_archive::zip::Civil;
    use jiff::tz::Offset;
    use jiff::{SignedDuration, Timestamp};
    use proptest::prelude::*;

    use super::Time;

    /// A time's year, month, day, hour, minute, second and nanosecond,
    /// and whether it is UTC.
    type Fields = (i32, u8, u8, u8, u8, u8, u32, bool);

    /// The fields of `time`, an instant's in UTC.
    fn fields(time: Option<Time>) -> Option<Fields> {
        time.map(|time| {
            let (civil, utc) = match time {
                Time::Utc(instant) => (Offset::UTC.to_datetime(instant), true),
                Time::Local(civil) => (civil, false),
            };
            let small = |field: i8| u8::try_from(field).expect("a field of a clock");
            (
                i32::from(civil.year()),
                small(civil.month()),
                small(civil.day()),
                small(civil.hour()),
                small(civil.minute()),
                small(civil.second()),
                u32::try_from(civil.subsec_nanosecond()).expect("a fraction"),
                utc,
            )
        })
    }

    /// The oracle: every day from 1970-01-01 to 2400-12-31, counted a day
    /// at a time by the proleptic Gregorian calendar's rules as ISO 8601
    /// states them -- thirty days hath September, April, June and November,
    /// February twenty-eight and twenty-nine in a year divisible by 4 but
    /// not by 100 unless by 400 -- a second computation, independent of
    /// jiff's, which the code reads by. Its index is the day's count since
    /// 1970.
    fn calendar_days() -> &'static [(i32, u8, u8)] {
        /// Counted once for every test and case that asks.
        static DAYS: LazyLock<Vec<(i32, u8, u8)>> = LazyLock::new(counted_days);
        &DAYS
    }

    /// The days [`calendar_days`] holds, counted.
    fn counted_days() -> Vec<(i32, u8, u8)> {
        let mut days = Vec::new();
        let (mut year, mut month, mut day) = (1970, 1, 1);
        while year <= 2400 {
            days.push((year, month, day));
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let length = match month {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            if day < length {
                day += 1;
            } else if month < 12 {
                (month, day) = (month + 1, 1);
            } else {
                (year, month, day) = (year + 1, 1, 1);
            }
        }
        days
    }

    /// The oracle's day `count` days after 1970-01-01.
    fn day_numbered(days: &[(i32, u8, u8)], count: i64) -> (i32, u8, u8) {
        days[usize::try_from(count).expect("after 1970")]
    }

    /// The oracle's count since 1970 of `day`.
    fn number_of_day(days: &[(i32, u8, u8)], day: (i32, u8, u8)) -> i64 {
        let index = days.binary_search(&day).expect("a day of the oracle");
        i64::try_from(index).expect("a count")
    }

    /// Verifies: REQ-FORMAT-278. Technique: boundary. Oracle: reference
    /// (libarchive's `get_time`, which hands the fields to `mktime`).
    #[test]
    fn a_dos_time_is_read_as_mktime_reads_it() {
        // 2004-09-21 13:45:58: year 24, month 9, day 21, hour 13, minute
        // 45, second 29 * 2.
        let packed = 0x3135_6dbd;
        assert_eq!(
            fields(Time::from_dos(packed)),
            Some((2004, 9, 21, 13, 45, 58, 0, false))
        );
        // Month 0 and day 0 carry over: 1980-00-00 is 1979-11-30.
        assert_eq!(
            fields(Time::from_dos(0)),
            Some((1979, 11, 30, 0, 0, 0, 0, false))
        );
        // Every field at its largest: 2107-15-31 31:63:62 is 2108-04-01
        // 08:04:02, the last a packed time can say.
        assert_eq!(
            fields(Time::from_dos(u32::MAX)),
            Some((2108, 4, 1, 8, 4, 2, 0, false))
        );
        // An extended time's odd second and fraction, on the last second
        // of a year.
        let last = (24 << 25) | (12 << 21) | (31 << 16) | (23 << 11) | (59 << 5) | 0x1d;
        assert_eq!(
            fields(Time::from_dos_finer(
                last,
                SignedDuration::new(1, 123_456_700)
            )),
            Some((2004, 12, 31, 23, 59, 59, 123_456_700, false))
        );
    }

    /// Verifies: REQ-FORMAT-278. Technique: boundary. Oracle: specification
    /// (POSIX time; FILETIME's 100-nanosecond intervals from 1601-01-01,
    /// and 116,444,736,000,000,000 of them to 1970, as Microsoft documents
    /// them).
    #[test]
    fn unix_seconds_and_filetimes_are_read_to_the_nanosecond() {
        assert_eq!(
            fields(Time::from_unix(0, 0)),
            Some((1970, 1, 1, 0, 0, 0, 0, true))
        );
        assert_eq!(
            fields(Time::from_unix(951_782_400, 5_000)),
            Some((2000, 2, 29, 0, 0, 0, 5_000, true))
        );
        assert_eq!(
            fields(Time::from_unix(-1, 2_000_000_000)),
            Some((1969, 12, 31, 23, 59, 59, 999_999_999, true))
        );
        // 2001-09-09T01:46:40Z as FILETIME.
        let intervals = (1_000_000_000u64 + 11_644_473_600) * 10_000_000 + 1234;
        assert_eq!(
            fields(Time::from_filetime(intervals)),
            Some((2001, 9, 9, 1, 46, 40, 123_400, true))
        );
        assert_eq!(
            Time::from_unix(1_700_000_000, 0),
            Some(Time::Utc(
                Timestamp::from_second(1_700_000_000).expect("an instant")
            ))
        );
        // Around 1601, 1970 and 2038: FILETIME's first interval, the
        // epoch, the interval before it, and the second after the last a
        // signed 32-bit count of seconds holds.
        for (intervals, expected) in [
            (0, (1601, 1, 1, 0, 0, 0, 0, true)),
            (1, (1601, 1, 1, 0, 0, 0, 100, true)),
            (116_444_736_000_000_000, (1970, 1, 1, 0, 0, 0, 0, true)),
            (
                116_444_735_999_999_999,
                (1969, 12, 31, 23, 59, 59, 999_999_900, true),
            ),
            (
                (2_147_483_648 + 11_644_473_600) * 10_000_000,
                (2038, 1, 19, 3, 14, 8, 0, true),
            ),
        ] {
            assert_eq!(
                fields(Time::from_filetime(intervals)),
                Some(expected),
                "{intervals}"
            );
        }
    }

    /// Verifies: REQ-FORMAT-278. Technique: boundary. Oracle: specification
    /// (jiff's instants end at 9999-12-30T22:00:00.999999999Z).
    #[test]
    fn a_time_past_jiff_s_instants_is_none() {
        assert_eq!(Time::from_unix(i64::MAX, 0), None);
        assert_eq!(Time::from_unix(i64::MIN, 0), None);
        let last = (253_402_207_200 + 11_644_473_600) * 10_000_000 + 9_999_999;
        assert_eq!(
            fields(Time::from_filetime(last)),
            Some((9999, 12, 30, 22, 0, 0, 999_999_900, true))
        );
        assert_eq!(Time::from_filetime(last + 1), None);
        assert_eq!(Time::from_filetime(u64::MAX), None);
    }

    /// Verifies: REQ-FORMAT-278. Technique: exhaustive, boundary. Oracle:
    /// specification (the proleptic Gregorian calendar of ISO 8601, counted
    /// a day at a time by [`calendar_days`]). Every day from 1970 to 2400 -- the leap
    /// days of the rules of 4 and 400 and the Februaries the rule of 100
    /// ends on the 28th among them -- is the day RAR 5's Unix seconds of its
    /// first and last second name; and every day from 1980 to 2107, packed as
    /// MS-DOS packs it, is read as that day by RAR 4's reader and by the
    /// ZIP reader's [`Civil::of_dos`] alike.
    #[test]
    fn every_day_from_1970_to_2400_is_read_as_the_calendar_counts_it() {
        let days = calendar_days();
        assert_eq!(days.len(), 157_420);
        for edge in [(2000, 2, 29), (2100, 2, 28), (2100, 3, 1), (2400, 2, 29)] {
            assert!(days.binary_search(&edge).is_ok(), "{edge:?}");
        }
        assert!(days.binary_search(&(2100, 2, 29)).is_err());
        for (count, &(year, month, day)) in (0i64..).zip(days) {
            assert_eq!(
                fields(Time::from_unix(count * 86_400, 0)),
                Some((year, month, day, 0, 0, 0, 0, true))
            );
            assert_eq!(
                fields(Time::from_unix(count * 86_400 + 86_399, 0)),
                Some((year, month, day, 23, 59, 59, 0, true))
            );
            if !(1980..=2107).contains(&year) {
                continue;
            }
            let date = (u16::try_from(year - 1980).expect("seven bits") << 9)
                | (u16::from(month) << 5)
                | u16::from(day);
            let time = (23 << 11) | (59 << 5) | 0x1d;
            assert_eq!(
                fields(Time::from_dos((u32::from(date) << 16) | u32::from(time))),
                Some((year, month, day, 23, 59, 58, 0, false))
            );
            assert_eq!(
                Civil::of_dos(date, time).map(|civil| (
                    i32::from(civil.year),
                    civil.month,
                    civil.day
                )),
                Some((year, month, day))
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-FORMAT-278. Technique: property. Oracle: reference
        /// (C's `mktime`, which libarchive's `get_time` hands the fields
        /// to, computed again over [`calendar_days`]: the month carried into the
        /// year, the first of that month counted, and the day, the hour, the
        /// minute and the second added as seconds). Any packed time, each
        /// field in its range or out of it, is read as `mktime` normalises
        /// it.
        #[test]
        fn any_packed_dos_time_is_read_as_mktime_normalises_it(packed: u32) {
            let days = calendar_days();
            let field = |shift: u32, width: u32| i64::from((packed >> shift) & ((1 << width) - 1));
            let (month, day) = (field(21, 4) - 1, field(16, 5));
            let year = i32::try_from(1980 + field(25, 7) + month.div_euclid(12)).expect("a year");
            let first = number_of_day(days, (year, u8::try_from(month.rem_euclid(12) + 1).expect("a month"), 1));
            let seconds = (first + day - 1) * 86_400
                + field(11, 5) * 3600
                + field(5, 6) * 60
                + field(0, 5) * 2;
            let (year, month, day) = day_numbered(days, seconds.div_euclid(86_400));
            let second = u32::try_from(seconds.rem_euclid(86_400)).expect("a second of a day");
            let clock = |number: u32| u8::try_from(number).expect("a field of a clock");
            prop_assert_eq!(
                fields(Time::from_dos(packed)),
                Some((
                    year,
                    month,
                    day,
                    clock(second / 3600),
                    clock(second / 60 % 60),
                    clock(second % 60),
                    0,
                    false
                ))
            );
        }
    }
}
