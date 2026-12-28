// SPDX-License-Identifier: Apache-2.0

//! A day of the civil calendar, as an administrator's key is made and
//! expires on one: written `2026-12-12`, ISO 8601's calendar date, and
//! counted as the days since 1970-01-01, UTC.

use std::time::SystemTime;

use jiff::civil::{Date, DateTime, date};
use jiff::{SignedDuration, Span};

use super::Error;

/// The first day the count of days starts from.
const EPOCH: Date = date(1970, 1, 1);

/// The seconds a day has, as Unix time counts them: a day's first second
/// is its number of them since 1970.
const SECONDS: i64 = 24 * 60 * 60;

/// Its first moment, 1970-01-01T00:00:00 in UTC, which a moment's seconds
/// count from: civil, jiff's `civil::DateTime`, whose calendar holds
/// 9999's last day whole, where jiff's instants end a day short of it.
const MIDNIGHT: DateTime = EPOCH.at(0, 0, 0, 0);

/// A day: what an administrator's entry says it was made and expires on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(i64);

impl Day {
    /// The day `at` falls on, at UTC.
    #[must_use]
    pub fn of(at: SystemTime) -> Self {
        let seconds = match at.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
        };
        Self::at(seconds)
    }

    /// Today, by the system's clock, at UTC: the one day every command that
    /// asks whether a key signs counts by.
    #[must_use]
    pub fn today() -> Self {
        Self::of(SystemTime::now())
    }

    /// The day the moment `seconds` after 1970 falls on, at UTC. jiff's
    /// calendar says it (decision 0107); a moment beyond the calendar's
    /// years, -9999 to 9999, falls on a day before every day of it, or
    /// after every one, as the count of days it falls on was: a moment of
    /// the year 50000 falls after any day an entry can expire on.
    #[must_use]
    pub fn at(seconds: i64) -> Self {
        MIDNIGHT
            .checked_add(SignedDuration::from_secs(seconds))
            .map_or(
                Self(if seconds < 0 { i64::MIN } else { i64::MAX }),
                |moment| Self(number(moment.date())),
            )
    }

    /// The same date `years` later: the 29th of February, in a year without
    /// one, the 28th. A year beyond the calendar's, -9999 to 9999, is held
    /// at its first or last day.
    #[must_use]
    pub fn years_later(self, years: i64) -> Self {
        // jiff adds years as the calendar does, a day its month lacks taken
        // back to the month's last.
        let later = Span::new()
            .try_years(years)
            .ok()
            .and_then(|span| civil(self.0).checked_add(span).ok())
            .unwrap_or(if years < 0 { Date::MIN } else { Date::MAX });
        Self(number(later))
    }

    /// The day `days` later: a day earlier for a negative count.
    #[must_use]
    pub fn days_later(self, days: i64) -> Self {
        Self(self.0.saturating_add(days))
    }

    /// The days since 1970-01-01 it is.
    #[must_use]
    pub fn number(self) -> i64 {
        self.0
    }

    /// Its first second, in seconds since 1970 at UTC: the moment a
    /// program that keeps no calendar compares its clock with.
    #[must_use]
    pub fn first_second(self) -> i64 {
        self.0.saturating_mul(SECONDS)
    }
}

impl std::fmt::Display for Day {
    /// `2026-12-12`; a day beyond the calendar's years, -9999 to 9999, as
    /// its first or last day.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let date = civil(self.0);
        write!(
            formatter,
            "{:04}-{:02}-{:02}",
            date.year(),
            date.month(),
            date.day()
        )
    }
}

impl std::str::FromStr for Day {
    type Err = Error;

    /// `YYYY-MM-DD`, and a date the calendar has: the 30th of February is
    /// none.
    fn from_str(written: &str) -> Result<Self, Error> {
        let refused = || Error::Day {
            written: written.to_owned(),
        };
        let bytes = written.as_bytes();
        let shaped = bytes.len() == 10
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(at, byte)| at == 4 || at == 7 || byte.is_ascii_digit());
        if !shaped {
            return Err(refused());
        }
        // So shaped, it is ISO 8601's calendar date as jiff reads it, its
        // year one of jiff's: what the calendar lacks, jiff refuses.
        written
            .parse::<Date>()
            .map(|date| Self(number(date)))
            .map_err(|_| refused())
    }
}

/// The days since 1970-01-01 `date` is: a span of days alone, which jiff
/// counts without rounding and never fails to.
fn number(date: Date) -> i64 {
    i64::from((date - EPOCH).get_days())
}

/// The date the days since 1970-01-01 are, held at the calendar's first or
/// last day beyond its years.
fn civil(number: i64) -> Date {
    Span::new()
        .try_days(number)
        .ok()
        .and_then(|span| EPOCH.checked_add(span).ok())
        .unwrap_or(if number < 0 { Date::MIN } else { Date::MAX })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{Day, SECONDS};

    fn day(written: &str) -> Day {
        written.parse().expect("a date")
    }

    /// Verifies: REQ-VAULT-200, REQ-VAULT-201. Technique: boundary.
    /// Oracle: specification, the days GNU `date -u` counts to each date.
    /// The epoch and the day before it, the leap days of the rules of 4
    /// and 400, and the first and last day the form's four digits write.
    #[test]
    fn a_day_is_counted_from_the_first_of_january_1970() {
        assert_eq!(day("1970-01-01").number(), 0);
        assert_eq!(day("2026-12-12").number(), 20_799);
        assert_eq!(day("2000-02-29").number(), 11_016);
        assert_eq!(day("2000-03-01").number(), 11_017);
        assert_eq!(day("2024-02-29").number(), 19_782);
        assert_eq!(day("1969-12-31").number(), -1);
        assert_eq!(day("0000-01-01").number(), -719_528);
        assert_eq!(day("9999-12-31").number(), 2_932_896);
        for written in [
            "0000-01-01",
            "1969-12-31",
            "1970-01-01",
            "2000-02-29",
            "2026-12-12",
            "2100-12-31",
            "9999-12-31",
        ] {
            assert_eq!(day(written).to_string(), written);
        }
    }

    /// Verifies: REQ-VAULT-200. Technique: boundary. Oracle: reference,
    /// GNU `date -u -d <day> +%s` of the same day. A day's first second:
    /// the epoch, a leap day, the turn of a century and of 2400, and a day
    /// before the epoch.
    #[test]
    fn a_day_s_first_second_is_counted_from_1970_at_utc() {
        for (written, seconds) in [
            ("1970-01-01", 0),
            ("2000-02-29", 951_782_400),
            ("2024-03-01", 1_709_251_200),
            ("2027-01-31", 1_801_353_600),
            ("2100-03-01", 4_107_542_400),
            ("2400-02-29", 13_574_563_200),
            ("1969-12-31", -86_400),
        ] {
            assert_eq!(day(written).first_second(), seconds, "{written}");
        }
    }

    /// Verifies: REQ-VAULT-200, REQ-VAULT-201. Technique: boundary.
    /// Oracle: specification, jiff's calendar of years -9999 to 9999. A
    /// day before year 0 is written with its sign, as the form's four
    /// digits never read back, and a day beyond the calendar's years as
    /// its first or last day.
    #[test]
    fn a_day_beyond_the_form_s_years_is_written_and_held_at_the_calendar_s_ends() {
        assert_eq!(Day(-719_529).to_string(), "-001-12-31");
        assert_eq!(Day(2_932_897).to_string(), "9999-12-31");
        assert_eq!(Day(i64::MAX).to_string(), "9999-12-31");
        assert_eq!(Day(i64::MIN).to_string(), "-9999-01-01");
    }

    /// Verifies: REQ-VAULT-200. Technique: partition. Oracle:
    /// specification, the Gregorian calendar's leap years.
    #[test]
    fn a_date_the_calendar_does_not_have_is_refused() {
        for written in [
            "2026-02-29",
            "1900-02-29",
            "2100-02-29",
            "2026-04-31",
            "2026-13-01",
            "2026-00-10",
            "2026-01-00",
            "2026-1-01",
            "2026/01/01",
            "20260101",
            "2026-01-0a",
            "",
        ] {
            assert!(written.parse::<Day>().is_err(), "{written:?}");
        }
        for written in ["2000-02-29", "2024-02-29", "2026-01-31", "2026-11-30"] {
            assert!(written.parse::<Day>().is_ok(), "{written:?}");
        }
        let refused = "2026-02-30".parse::<Day>().expect_err("refused");
        assert!(
            refused.to_string().contains("2026-02-30"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-VAULT-200. Technique: boundary. Oracle:
    /// specification, the Gregorian calendar's leap years: a leap day a
    /// year on, a century on that is no leap year and four centuries on
    /// that is, across the epoch backwards, and beyond the calendar's
    /// years, held at its first or last day.
    #[test]
    fn a_year_later_is_the_same_date_and_a_leap_day_the_28th() {
        assert_eq!(day("2026-12-12").years_later(1), day("2027-12-12"));
        assert_eq!(day("2024-02-29").years_later(1), day("2025-02-28"));
        assert_eq!(day("2024-02-29").years_later(4), day("2028-02-29"));
        assert_eq!(day("2026-01-31").years_later(1), day("2027-01-31"));
        assert_eq!(day("2000-02-29").years_later(100), day("2100-02-28"));
        assert_eq!(day("2000-02-29").years_later(-100), day("1900-02-28"));
        assert_eq!(day("2000-02-29").years_later(400), day("2400-02-29"));
        assert_eq!(day("1970-01-01").years_later(-1), day("1969-01-01"));
        assert_eq!(day("9999-12-31").years_later(1), day("9999-12-31"));
        assert_eq!(day("2026-12-12").years_later(i64::MAX), day("9999-12-31"));
        assert_eq!(
            day("2026-12-12").years_later(i64::MIN).to_string(),
            "-9999-01-01"
        );
    }

    #[test]
    fn days_later_count_over_a_month_s_and_a_year_s_end() {
        assert_eq!(day("2027-12-12").days_later(30), day("2028-01-11"));
        assert_eq!(day("2028-02-28").days_later(1), day("2028-02-29"));
        assert_eq!(day("2026-01-01").days_later(-1), day("2025-12-31"));
        assert_eq!(day("2026-12-12").days_later(0), day("2026-12-12"));
    }

    #[test]
    fn the_day_of_a_moment_is_the_day_it_falls_on_at_utc() {
        let noon = SystemTime::UNIX_EPOCH + Duration::from_hours(20_799 * 24 + 12);
        assert_eq!(Day::of(noon), day("2026-12-12"));
        let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(Day::of(before), day("1969-12-31"));
        assert_eq!(Day::at(SECONDS - 1), day("1970-01-01"));
        assert_eq!(Day::at(SECONDS), day("1970-01-02"));
    }

    /// Verifies: REQ-VAULT-200, M3.376. Technique: boundary. Oracle:
    /// specification, jiff's calendar of years -9999 to 9999. The last
    /// second of 9999 falls on its last day; the next, and a moment
    /// 10^12 seconds on, fall after every day an entry can expire on, and
    /// one 10^12 seconds before 1970 before every one, as a count of days
    /// orders them.
    #[test]
    fn a_moment_beyond_the_calendar_falls_after_or_before_every_day_of_it() {
        let last = 253_402_300_799;
        assert_eq!(Day::at(last), day("9999-12-31"));
        for later in [last + 1, 1_000_000_000_000, i64::MAX] {
            assert_eq!(Day::at(later), Day(i64::MAX), "{later}");
            assert!(Day::at(later) > day("9999-12-31"), "{later}");
        }
        for earlier in [-1_000_000_000_000, i64::MIN] {
            assert_eq!(Day::at(earlier), Day(i64::MIN), "{earlier}");
            assert!(Day::at(earlier) < day("0000-01-01"), "{earlier}");
        }
    }

    /// Verifies: decision 0060. Technique: example. Oracle: specification.
    /// Today is the day the system's clock falls on, read between two
    /// readings of it. Oracle: [`Day::of`] of the clock.
    #[test]
    fn today_is_the_day_the_system_s_clock_falls_on() {
        let before = Day::of(SystemTime::now());
        let today = Day::today();
        let after = Day::of(SystemTime::now());
        assert!(
            before <= today && today <= after,
            "{before} {today} {after}"
        );
    }

    mod properties {
        //! Every day is written and read back as itself.

        use proptest::prelude::*;

        use crate::administrator::day::Day;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn every_day_is_read_back_as_it_was_written(number in -719_528_i64..=2_932_896) {
                let written = Day(number).to_string();
                prop_assert_eq!(written.parse::<Day>().ok(), Some(Day(number)));
            }

            #[test]
            fn any_text_is_a_day_or_refused(text in "[0-9-]{0,12}") {
                if let Ok(read) = text.parse::<Day>() {
                    prop_assert_eq!(read.to_string(), text);
                }
            }
        }
    }
}
