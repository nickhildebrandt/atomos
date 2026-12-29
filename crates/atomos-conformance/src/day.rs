// SPDX-License-Identifier: Apache-2.0

//! A day of the calendar, UTC: what a rule whose verdict moves with the date
//! is handed by the driver, never reads from the clock itself.

use std::fmt;

use jiff::Span;
use jiff::civil::{Date, date};

/// The first day the count of days starts from.
const EPOCH: Date = date(1970, 1, 1);

/// A day of the proleptic Gregorian calendar, in the years jiff holds,
/// -9999 to 9999: the workspace's one calendar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(Date);

impl Day {
    /// The day `days` after 1970-01-01 -- before it, where negative --
    /// held at the calendar's first or last day beyond them.
    #[must_use]
    pub fn from_unix_days(days: i64) -> Self {
        Self(EPOCH).plus(days)
    }

    /// The day, in UTC, of the moment `seconds` after 1970-01-01 00:00 UTC
    /// -- before it, where negative: a commit's time as Git says it, or the
    /// clock's.
    #[must_use]
    pub fn from_unix_seconds(seconds: i64) -> Self {
        jiff::Timestamp::from_second(seconds).map_or(
            Self(if seconds < 0 { Date::MIN } else { Date::MAX }),
            |moment| Self(jiff::tz::Offset::UTC.to_datetime(moment).date()),
        )
    }

    /// The day `days` after this one, held at the calendar's first or last
    /// day beyond them.
    #[must_use]
    pub fn plus(self, days: i64) -> Self {
        Span::new()
            .try_days(days)
            .ok()
            .and_then(|span| self.0.checked_add(span).ok())
            .map_or(Self(if days < 0 { Date::MIN } else { Date::MAX }), Self)
    }

    /// The same day a year on: the 28 February where this is a 29 February
    /// and the next year has none; held at the calendar's last day beyond
    /// it.
    #[must_use]
    pub fn a_year_on(self) -> Self {
        Span::new()
            .try_years(1)
            .ok()
            .and_then(|span| self.0.checked_add(span).ok())
            .map_or(Self(Date::MAX), Self)
    }

    /// The day `months` calendar months after this one: the same day of
    /// the month, or that month's last where it has fewer days (2026-11-30
    /// and three months, 2027-02-28), held at the calendar's first or last
    /// day beyond them.
    #[must_use]
    pub fn plus_months(self, months: i64) -> Self {
        Span::new()
            .try_months(months)
            .ok()
            .and_then(|span| self.0.checked_add(span).ok())
            .map_or(Self(if months < 0 { Date::MIN } else { Date::MAX }), Self)
    }

    /// The day written `YYYY-MM-DD`, a day the calendar has, in the years
    /// 0000 to 9999; anything else is none.
    #[must_use]
    pub fn written(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 10
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || !text
                .bytes()
                .enumerate()
                .all(|(at, byte)| at == 4 || at == 7 || byte.is_ascii_digit())
        {
            return None;
        }
        let year = text.get(0..4)?.parse::<i16>().ok()?;
        let month = text.get(5..7)?.parse::<i8>().ok()?;
        let day = text.get(8..10)?.parse::<i8>().ok()?;
        Date::new(year, month, day).ok().map(Self)
    }

    /// The day as the workspace's library of time holds it: what a reader
    /// that times its own work by the calendar takes it as.
    #[must_use]
    pub const fn date(self) -> Date {
        self.0
    }

    /// The whole days from `earlier` to this day, negative where `earlier`
    /// is the later one.
    #[must_use]
    pub fn days_since(self, earlier: Self) -> i64 {
        // A span of days alone between two dates, which jiff computes
        // without rounding and never fails to.
        i64::from((self.0 - earlier.0).get_days())
    }
}

impl From<Date> for Day {
    /// The day `date` is: a date of jiff's calendar, such as the one a
    /// moment falls on in UTC, which the driver asks jiff for.
    fn from(date: Date) -> Self {
        Self(date)
    }
}

impl From<Day> for Date {
    /// The date of jiff's calendar `day` is, for a reader that counts by
    /// jiff's dates.
    fn from(day: Day) -> Self {
        day.0
    }
}

impl fmt::Display for Day {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Day;

    /// Partition and boundary: the epoch, the leap days the rules of 4,
    /// 100 and 400 make or refuse, the ends of the years the form holds;
    /// the oracle is the Gregorian calendar itself.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_day_is_read_only_where_the_calendar_has_it() {
        let read = |text: &str| Day::written(text).map(|day| day.to_string());
        assert_eq!(Day::written("1970-01-01"), Some(Day::from_unix_days(0)));
        assert_eq!(Day::written("1969-12-31"), Some(Day::from_unix_days(-1)));
        assert_eq!(
            Day::written("2000-03-01"),
            Some(Day::from_unix_days(11_017))
        );
        for leap in ["2024-02-29", "2000-02-29", "0000-02-29", "9999-12-31"] {
            assert_eq!(read(leap).as_deref(), Some(leap));
        }
        // The day as the library of time holds it, as a reader that times
        // its own work by the calendar takes it.
        assert_eq!(
            Day::written("2024-02-29").map(Day::date),
            Some(jiff::civil::date(2024, 2, 29))
        );
        for wrong in [
            "1900-02-29",
            "2027-02-30",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-01-00",
            "2026-1-01",
            "2026-01-011",
            "2026/01/01",
            "+026-01-01",
            "2026-01-0x",
            "",
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }

    /// Boundary: adding days across a quarter and back over the epoch, and
    /// at the ends of the range, where the sum saturates; the oracle is the
    /// proleptic Gregorian calendar (ISO 8601).
    /// Verifies: C-LISTS-1
    #[test]
    fn days_are_added_without_overflowing() {
        let day = Day::from_unix_days(0);
        assert_eq!(day.plus(92).to_string(), "1970-04-03");
        assert_eq!(day.plus(-1).to_string(), "1969-12-31");
        assert_eq!(
            Day::from_unix_days(i64::MAX).plus(1),
            Day::from_unix_days(i64::MAX)
        );
        // Beyond the calendar's years, a day is held at its first or last.
        assert_eq!(Day::from_unix_days(i64::MAX).to_string(), "9999-12-31");
        assert_eq!(Day::from_unix_days(i64::MIN).to_string(), "-009999-01-01");
        assert_eq!(
            Day::from_unix_days(0).plus(i64::MIN),
            Day::from_unix_days(i64::MIN)
        );
    }

    /// Example: a date of jiff's calendar is the day it names -- the day
    /// after a leap day, and the calendar's last; the oracle is the count
    /// of days since 1970 GNU `date -u` gives each.
    /// Verifies: M3.376
    #[test]
    fn a_date_is_the_day_it_names() {
        assert_eq!(
            Day::from(jiff::civil::date(2000, 3, 1)),
            Day::from_unix_days(11_017)
        );
        assert_eq!(
            Day::from(jiff::civil::date(9999, 12, 31)),
            Day::from_unix_days(2_932_896)
        );
    }

    /// Boundary: months added to a day the later month has, to the last
    /// days of months longer than the month they reach -- into a leap
    /// February and a common one -- across a year, and at the ends of the
    /// range, where the sum saturates; the oracle is the Gregorian
    /// calendar's months (ISO 8601), the coordinator's example of
    /// 2026-12-29 among them: a row written on 27 December may end on 27
    /// March.
    /// Verifies: C-LISTS-1
    #[test]
    fn months_are_added_by_the_calendar_s_months() {
        let day = |text: &str| Day::written(text).expect("a day");
        for (from, months, to) in [
            ("2026-12-27", 3, "2027-03-27"),
            ("2026-12-22", 3, "2027-03-22"),
            ("2026-12-01", 3, "2027-03-01"),
            ("2026-11-30", 3, "2027-02-28"),
            ("2027-11-30", 3, "2028-02-29"),
            ("2026-12-31", 3, "2027-03-31"),
            ("2027-01-31", 1, "2027-02-28"),
            ("2027-03-31", -1, "2027-02-28"),
        ] {
            assert_eq!(
                day(from).plus_months(months),
                day(to),
                "{from} and {months}"
            );
        }
        assert_eq!(
            Day::from_unix_days(i64::MAX).plus_months(1),
            Day::from_unix_days(i64::MAX)
        );
        assert_eq!(
            Day::from_unix_days(0).plus_months(i64::MIN),
            Day::from_unix_days(i64::MIN)
        );
    }

    /// Boundary: a moment's day at the first and the last second of a day,
    /// before the epoch too; the oracle is UTC's day of 86,400 seconds.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_moment_falls_on_its_day_in_utc() {
        for (seconds, day) in [
            (0, "1970-01-01"),
            (86_399, "1970-01-01"),
            (86_400, "1970-01-02"),
            (-1, "1969-12-31"),
            (-86_400, "1969-12-31"),
            (-86_401, "1969-12-30"),
            (1_798_761_599, "2026-12-31"),
        ] {
            assert_eq!(
                Day::from_unix_seconds(seconds).to_string(),
                day,
                "{seconds}"
            );
        }
    }

    /// Boundary: the days between two days across a leap day, both ways,
    /// and between the calendar's ends; the oracle is the count of days
    /// since 1970 each was made from.
    /// Verifies: C-LISTS-1
    #[test]
    fn the_days_between_two_days_are_counted_whole() {
        let day = |text: &str| Day::written(text).expect("a day");
        assert_eq!(day("2027-04-19").days_since(day("2026-10-17")), 184);
        assert_eq!(day("2024-03-01").days_since(day("2024-02-28")), 2);
        assert_eq!(day("2024-02-28").days_since(day("2024-03-01")), -2);
        assert_eq!(
            Day::from_unix_days(i64::MAX).days_since(Day::from_unix_days(i64::MIN)),
            7_304_483
        );
    }

    /// Boundary: a year on from a day of an ordinary year, from a leap
    /// day, from the day before one, and from the calendar's last year,
    /// where it saturates; the oracle is the Gregorian calendar, whose
    /// year on from 29 February keeps the month and takes its last day.
    /// Verifies: REQ-CI-6253
    #[test]
    fn a_year_on_keeps_the_month_and_day_or_takes_the_month_s_last() {
        let on = |text: &str| Day::written(text).map(|day| day.a_year_on().to_string());
        assert_eq!(on("2027-03-01").as_deref(), Some("2028-03-01"));
        assert_eq!(on("2028-02-29").as_deref(), Some("2029-02-28"));
        assert_eq!(on("2027-02-28").as_deref(), Some("2028-02-28"));
        assert_eq!(on("2026-12-31").as_deref(), Some("2027-12-31"));
        assert_eq!(on("9999-06-01").as_deref(), Some("9999-12-31"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (round trip): every day of the form's years is written
        /// and read back as itself, and consecutive days are one apart.
        /// Verifies: C-LISTS-1
        #[test]
        fn every_day_of_the_form_reads_back_as_itself(days in -719_528_i64..2_932_896) {
            let day = Day::from_unix_days(days);
            let written = day.to_string();
            prop_assert_eq!(Day::written(&written), Some(day));
            prop_assert!(Day::written(&day.plus(1).to_string()) > Some(day));
            prop_assert_eq!(day.days_since(Day::from_unix_days(0)), days);
        }
    }
}
