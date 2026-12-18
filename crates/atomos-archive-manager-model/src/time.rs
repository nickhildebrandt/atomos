// SPDX-License-Identifier: GPL-3.0-or-later

//! When an entry was modified. A tar archive says it in seconds since the
//! epoch; a ZIP archive in MS-DOS's local date and time, with no time zone,
//! unless an extended timestamp field adds the epoch's seconds. The engine
//! keeps what the archive says, and asks a [`Clock`] -- the program's, which
//! knows the person's time zone -- where it has to turn one into the other.

/// A date and time without a time zone, as MS-DOS wrote them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Civil {
    /// The year, 1980 to 2107 in a ZIP archive.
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
}

/// When an entry was modified, as its archive says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Modified {
    /// Seconds since 1970-01-01 00:00 UTC.
    Unix(i64),
    /// A local date and time of an unknown time zone.
    Local(Civil),
}

/// What turns a local date and time into seconds since the epoch and back:
/// the program's clock knows the person's time zone, a test's is UTC.
pub trait Clock: Send + Sync {
    /// The seconds since the epoch of a local date and time; nothing where
    /// it does not exist.
    fn unix(&self, civil: &Civil) -> Option<i64>;

    /// The local date and time of seconds since the epoch; nothing where it
    /// cannot be said.
    fn civil(&self, unix: i64) -> Option<Civil>;
}

/// The clock of Coordinated Universal Time, which knows no time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Utc;

impl Clock for Utc {
    fn unix(&self, civil: &Civil) -> Option<i64> {
        let valid = (1..=12).contains(&civil.month)
            && civil.day >= 1
            && civil.day <= days_in_month(i64::from(civil.year), civil.month)
            && civil.hour < 24
            && civil.minute < 60
            && civil.second < 60;
        valid.then(|| {
            days_from_civil(i64::from(civil.year), civil.month, civil.day) * 86_400
                + i64::from(civil.hour) * 3_600
                + i64::from(civil.minute) * 60
                + i64::from(civil.second)
        })
    }

    fn civil(&self, unix: i64) -> Option<Civil> {
        let days = unix.div_euclid(86_400);
        let seconds = unix.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Some(Civil {
            year: u16::try_from(year).ok()?,
            month,
            day,
            hour: u8::try_from(seconds / 3_600).ok()?,
            minute: u8::try_from(seconds % 3_600 / 60).ok()?,
            second: u8::try_from(seconds % 60).ok()?,
        })
    }
}

impl Modified {
    /// The seconds since the epoch, through `clock` for a local time.
    #[must_use]
    pub fn unix(&self, clock: &dyn Clock) -> Option<i64> {
        match self {
            Self::Unix(seconds) => Some(*seconds),
            Self::Local(civil) => clock.unix(civil),
        }
    }
}

/// Whether `year` is a leap year of the Gregorian calendar.
fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// The days of `month` in `year`.
fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The days since 1970-01-01 of a Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The Gregorian date of days since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u8, u8) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    // Both are in range by construction: a day of 1 to 31, a month of 1 to
    // 12.
    (
        year,
        u8::try_from(month).unwrap_or(1),
        u8::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::{Civil, Clock, Modified, Utc};

    #[test]
    fn utc_turns_dates_into_seconds_and_back() {
        let civil = Civil {
            year: 2026,
            month: 11,
            day: 15,
            hour: 9,
            minute: 59,
            second: 22,
        };
        assert_eq!(Utc.unix(&civil), Some(1_794_736_762));
        assert_eq!(Utc.civil(1_794_736_762), Some(civil));
        assert_eq!(
            Utc.civil(0)
                .map(|civil| (civil.year, civil.month, civil.day)),
            Some((1970, 1, 1))
        );
        assert_eq!(
            Utc.unix(&Civil {
                year: 2024,
                month: 2,
                day: 29,
                hour: 0,
                minute: 0,
                second: 0
            }),
            Some(1_709_164_800)
        );
        assert_eq!(
            Utc.unix(&Civil {
                year: 2023,
                month: 2,
                day: 29,
                hour: 0,
                minute: 0,
                second: 0
            }),
            None
        );
        assert_eq!(Utc.civil(i64::MAX), None);
        let new_year = Civil {
            year: 2026,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 59,
        };
        assert_eq!(Utc.unix(&new_year), Some(1_798_761_599));
        assert_eq!(
            Utc.unix(&Civil {
                day: 32,
                ..new_year
            }),
            None
        );
        assert_eq!(
            Utc.unix(&Civil {
                hour: 24,
                ..new_year
            }),
            None
        );
        assert_eq!(Modified::Unix(5).unix(&Utc), Some(5));
        assert_eq!(Modified::Local(civil).unix(&Utc), Some(1_794_736_762));
    }
}
