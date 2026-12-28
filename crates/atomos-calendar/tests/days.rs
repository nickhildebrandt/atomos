// SPDX-License-Identifier: Apache-2.0

//! The day count both ways: the dates the callers meet against a count made
//! apart from the arithmetic, and the round trip over every day and every
//! date the callers count.

use atomos_calendar::{civil_from_days, days_from_civil};
use proptest::prelude::*;

/// The days since 1970-01-01 of the dates the callers meet first: 1970
/// itself, leap days of a year divisible by 4, by 100 (none) and by 400,
/// the first and the last of the four-digit years, and the last day of a
/// RAR archive's Windows FILETIME.
const DATES: [((i32, u8, u8), i64); 14] = [
    ((1970, 1, 1), 0),
    ((1969, 12, 31), -1),
    ((1972, 2, 29), 789),
    ((2000, 2, 29), 11_016),
    ((2000, 3, 1), 11_017),
    ((1900, 2, 28), -25_509),
    ((1900, 3, 1), -25_508),
    ((2024, 2, 29), 19_782),
    ((2100, 2, 28), 47_540),
    ((2100, 3, 1), 47_541),
    ((9999, 12, 31), 2_932_896),
    ((0, 1, 1), -719_528),
    ((-1, 12, 31), -719_529),
    ((60_056, 5, 28), 21_215_624),
];

/// The seconds of a day.
const DAY: i64 = 86_400;

/// The days of the first day of the first year an `i32` holds,
/// -2147483648-01-01.
const FIRST: i64 = -784_353_015_833;
/// The days of the last day of its last year, 2147483647-12-31.
const LAST: i64 = 784_351_576_776;

/// Whether `year` is a leap year of the proleptic Gregorian calendar.
fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// The days of `month` in `year`, from the calendar's rule.
fn days_in(year: i64, month: u8) -> u8 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Verifies: M3.336. Technique: boundary values of the calendar's leap
/// rule and of the years the callers count -- the ruling's example table
/// over leap years, 1970, 9999 and 60056. Oracle: each date's days counted
/// apart from this arithmetic, by Python's `datetime` within a period of
/// 400 years from 2000 and whole periods of 146,097 days beyond it.
#[test]
fn each_date_the_callers_meet_is_its_day_and_back() {
    for ((year, month, day), days) in DATES {
        assert_eq!(
            days_from_civil(year, month, day),
            days,
            "{year}-{month}-{day}"
        );
        assert_eq!(
            civil_from_days(days),
            (i64::from(year), month, day),
            "{days}"
        );
    }
}

/// Verifies: M3.336. Technique: boundary values of the count -- an `i64`
/// of days, and an `i64` of seconds over a day either way, the range
/// archive-read hands in. Oracle: the calendar's rule of the days of each
/// month, and the two ends' dates counted as the table's are.
#[test]
fn the_ends_of_a_count_are_dates() {
    for days in [i64::MIN / DAY - 1, i64::MAX / DAY, i64::MIN, i64::MAX] {
        let (year, month, day) = civil_from_days(days);
        assert!((1..=12).contains(&month), "{days}");
        assert!((1..=days_in(year, month)).contains(&day), "{days}");
    }
    assert_eq!(civil_from_days(i64::MAX / DAY), (292_277_026_596, 12, 4));
    assert_eq!(
        civil_from_days(i64::MIN / DAY - 1),
        (-292_277_022_657, 1, 27)
    );
    assert_eq!(days_from_civil(i32::MIN, 1, 1), FIRST);
    assert_eq!(days_from_civil(i32::MAX, 12, 31), LAST);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M3.336. Technique: property-based testing over every day
    /// an `i64` of seconds counts, the range archive-read hands in. Oracle:
    /// the calendar's rule -- a month 1 to 12, a day of it, and the next
    /// day's date the day after this one's.
    #[test]
    fn every_day_of_a_count_of_seconds_is_a_date(
        days in (i64::MIN / DAY - 1)..(i64::MAX / DAY),
    ) {
        let (year, month, day) = civil_from_days(days);
        prop_assert!((1..=12).contains(&month));
        prop_assert!((1..=days_in(year, month)).contains(&day));
        let next = if day < days_in(year, month) {
            (year, month, day + 1)
        } else if month < 12 {
            (year, month + 1, 1)
        } else {
            (year + 1, 1, 1)
        };
        prop_assert_eq!(civil_from_days(days + 1), next);
    }

    /// Verifies: M3.336. Technique: property-based testing over every day
    /// of the years an `i32` holds, which archive-read's times are. Oracle:
    /// the round trip -- the day's date counts back to the day.
    #[test]
    fn every_day_of_an_i32_year_is_a_date_and_back(days in FIRST..=LAST) {
        let (year, month, day) = civil_from_days(days);
        let Ok(year) = i32::try_from(year) else {
            return Err(TestCaseError::fail(format!("the year {year} of {days}")));
        };
        prop_assert_eq!(days_from_civil(year, month, day), days);
    }

    /// Verifies: M3.336. Technique: property-based testing over every date
    /// of the years an `i32` holds. Oracle: the round trip -- the date
    /// counts to a day that gives it back.
    #[test]
    fn every_date_of_an_i32_year_is_a_day_and_back(
        year in any::<i32>(),
        month in 1_u8..=12,
        day in 1_u8..=31,
    ) {
        let day = day.min(days_in(i64::from(year), month));
        let days = days_from_civil(year, month, day);
        prop_assert_eq!(civil_from_days(days), (i64::from(year), month, day));
    }
}
