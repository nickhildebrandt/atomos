// SPDX-License-Identifier: Apache-2.0

//! A day of the civil calendar, as an administrator's key is made and
//! expires on one: written `2026-12-12`, ISO 8601's calendar date, and
//! counted as the days since 1970-01-01, UTC.

use std::time::SystemTime;

use super::Error;

/// The seconds a day has, as Unix time counts them.
const SECONDS: i64 = 24 * 60 * 60;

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

    /// The day the moment `seconds` after 1970 falls on, at UTC: what a
    /// commit's time says.
    #[must_use]
    pub fn at(seconds: i64) -> Self {
        Self(seconds.div_euclid(SECONDS))
    }

    /// The same date `years` later: the 29th of February, in a year without
    /// one, the 28th.
    #[must_use]
    pub fn years_later(self, years: i64) -> Self {
        let (year, month, day) = civil(self.0);
        let year = year + years;
        let day = if month == 2 && day == 29 && !leap(year) {
            28
        } else {
            day
        };
        Self(days(year, month, day))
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
}

impl std::fmt::Display for Day {
    /// `2026-12-12`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (year, month, day) = civil(self.0);
        write!(formatter, "{year:04}-{month:02}-{day:02}")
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
        let number = |range: std::ops::Range<usize>| {
            written
                .get(range)
                .and_then(|digits| digits.parse::<i64>().ok())
                .ok_or_else(refused)
        };
        let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
        let longest = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap(year) => 29,
            2 => 28,
            _ => return Err(refused()),
        };
        if !(1..=longest).contains(&day) {
            return Err(refused());
        }
        Ok(Self(days(year, month, day)))
    }
}

/// Whether `year` has a 29th of February.
fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// The days since 1970-01-01 a date is: Howard Hinnant's `days_from_civil`,
/// a year counted from March so that the leap day is its last.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_era_days - 719_468
}

/// The date the days since 1970-01-01 are: `civil_from_days`, the other way.
fn civil(number: i64) -> (i64, i64, i64) {
    let shifted = number + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted - era * 146_097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{Day, SECONDS};

    fn day(written: &str) -> Day {
        written.parse().expect("a date")
    }

    #[test]
    fn a_day_is_counted_from_the_first_of_january_1970() {
        assert_eq!(day("1970-01-01").number(), 0);
        assert_eq!(day("2026-12-12").number(), 20_799);
        assert_eq!(day("2000-03-01").number(), 11_017);
        assert_eq!(day("1969-12-31").number(), -1);
        for written in ["1970-01-01", "2000-02-29", "2026-12-12", "2100-12-31"] {
            assert_eq!(day(written).to_string(), written);
        }
    }

    #[test]
    fn a_date_the_calendar_does_not_have_is_refused() {
        for written in [
            "2026-02-29",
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

    #[test]
    fn a_year_later_is_the_same_date_and_a_leap_day_the_28th() {
        assert_eq!(day("2026-12-12").years_later(1), day("2027-12-12"));
        assert_eq!(day("2024-02-29").years_later(1), day("2025-02-28"));
        assert_eq!(day("2024-02-29").years_later(4), day("2028-02-29"));
        assert_eq!(day("2026-01-31").years_later(1), day("2027-01-31"));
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
            fn every_day_is_read_back_as_it_was_written(number in -719_162_i64..2_932_896) {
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
