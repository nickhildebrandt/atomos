// SPDX-License-Identifier: Apache-2.0

//! The one day count of the proleptic Gregorian calendar: a date and the
//! days since 1970-01-01, both ways.
//!
//! What a format writes as a date and a program counts as days -- a RAR
//! archive's file times, an EU trusted list's instants, the engine's
//! moments, a test's oracle of a weekday -- is counted here and nowhere else
//! (roadmap M3.336). jiff remains the calendar of times in a zone (decision
//! 0107); its dates end with the year 9999, and a file's time a RAR archive
//! stores in a Windows FILETIME reaches the year 60056, which
//! [`civil_from_days`] counts to.
//!
//! The arithmetic is Howard Hinnant's (*chrono-Compatible Low-Level Date
//! Algorithms*): the year shifted to begin on the 1st of March, so that the
//! leap day falls last, and counted in eras of 400 years, 146,097 days,
//! after which the calendar repeats itself. No table of months, no loop and
//! no division that rounds towards zero where a negative count asks for the
//! floor.
//!
//! ```
//! use atomos_calendar::{civil_from_days, days_from_civil};
//!
//! assert_eq!(days_from_civil(2000, 2, 29), 11_016);
//! assert_eq!(civil_from_days(11_017), (2000, 3, 1));
//! assert_eq!(civil_from_days(-1), (1969, 12, 31));
//! ```

#![forbid(unsafe_code)]

/// The days of an era of 400 years.
const ERA: i64 = 146_097;

/// The days from 0000-03-01, the first day of the era Hinnant counts from,
/// to 1970-01-01.
const SHIFT: i64 = 719_468;

/// The days from 1970-01-01 to `year`-`month`-`day` of the proleptic
/// Gregorian calendar, negative before it.
///
/// A month from 1 to 12 and a day of that month are a date; anything else
/// is counted by the same arithmetic, never refused and never a panic,
/// into a number no date has: a caller holds what it reads to a date first
/// (a date is one exactly where [`civil_from_days`] gives it back). Every
/// year an `i32` holds is counted, so that no count overflows.
#[must_use]
pub fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let month = i64::from(month);
    // The year from the 1st of March: January and February are the last
    // months of the year before.
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + i64::from(day) - 1;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * ERA + of_era_days - SHIFT
}

/// The date of the proleptic Gregorian calendar `days` after 1970-01-01:
/// its year, its month from 1 to 12 and its day of that month. Every count
/// an `i64` holds is a date, counted in 128 bits so that none overflows:
/// the years run to about 25 quadrillion either way, which an `i64` holds.
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, u8, u8) {
    let days = i128::from(days) + i128::from(SHIFT);
    let era = days.div_euclid(i128::from(ERA));
    let of_era = days - era * i128::from(ERA);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // The month from March, 0 to 11, and the day of it, 1 to 31.
    let from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * from_march + 2) / 5 + 1;
    let month = if from_march < 10 {
        from_march + 3
    } else {
        from_march - 9
    };
    let year = year_of_era + era * 400 + i128::from(month <= 2);
    // The year of an i64 of days is within an i64, the month 1 to 12 and
    // the day 1 to 31: no fallback is ever taken.
    (
        i64::try_from(year).unwrap_or(i64::MAX),
        u8::try_from(month).unwrap_or(u8::MAX),
        u8::try_from(day).unwrap_or(u8::MAX),
    )
}
