// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/glib-utils.c`, `src/file-utils.c`; ported to Rust, a time
//! kept as the archive says it and turned by a clock the program gives.
//!
//! When an entry was modified. A tar archive says it in seconds since the
//! epoch; a ZIP archive in MS-DOS's local date and time, with no time zone,
//! unless an extended timestamp field adds the epoch's seconds. The engine
//! keeps what the archive says, and asks a [`Clock`] -- the program's, which
//! knows the person's time zone -- where it has to turn one into the other.

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::Offset;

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

/// The clock of Coordinated Universal Time, which knows no time zone: a
/// date and time are counted by jiff, atomos's one calendar (decision
/// 0107), in the years 0 to 9999 that both a [`Civil`] and jiff's instants
/// hold -- the last hours of 9999-12-31 excepted, which jiff keeps for the
/// time zones east of UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Utc;

impl Clock for Utc {
    fn unix(&self, civil: &Civil) -> Option<i64> {
        let time = DateTime::new(
            i16::try_from(civil.year).ok()?,
            i8::try_from(civil.month).ok()?,
            i8::try_from(civil.day).ok()?,
            i8::try_from(civil.hour).ok()?,
            i8::try_from(civil.minute).ok()?,
            i8::try_from(civil.second).ok()?,
            0,
        )
        .ok()?;
        Offset::UTC
            .to_timestamp(time)
            .ok()
            .map(Timestamp::as_second)
    }

    fn civil(&self, unix: i64) -> Option<Civil> {
        let time = Offset::UTC.to_datetime(Timestamp::from_second(unix).ok()?);
        Some(Civil {
            year: u16::try_from(time.year()).ok()?,
            month: u8::try_from(time.month()).ok()?,
            day: u8::try_from(time.day()).ok()?,
            hour: u8::try_from(time.hour()).ok()?,
            minute: u8::try_from(time.minute()).ok()?,
            second: u8::try_from(time.second()).ok()?,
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

    /// The midnight of `year`-`month`-`day`.
    fn midnight(year: u16, month: u8, day: u8) -> Civil {
        Civil {
            year,
            month,
            day,
            hour: 0,
            minute: 0,
            second: 0,
        }
    }

    /// Partition and boundary: the epoch and the second before it, the leap
    /// days the Gregorian rule keeps (2000, 2024) and drops (1900, 2100),
    /// the ends of a month and a year, and every field one past its range;
    /// the oracle is Python's `calendar.timegm`.
    #[test]
    fn utc_counts_the_calendar_s_days_and_refuses_what_it_lacks() {
        assert_eq!(Utc.unix(&midnight(1970, 1, 1)), Some(0));
        let before = Civil {
            hour: 23,
            minute: 59,
            second: 59,
            ..midnight(1969, 12, 31)
        };
        assert_eq!(Utc.unix(&before), Some(-1));
        assert_eq!(Utc.civil(-1), Some(before));
        assert_eq!(Utc.unix(&midnight(2000, 2, 29)), Some(951_782_400));
        assert_eq!(Utc.civil(951_782_400), Some(midnight(2000, 2, 29)));
        assert_eq!(Utc.unix(&midnight(1900, 2, 29)), None);
        assert_eq!(Utc.unix(&midnight(2100, 2, 29)), None);
        assert_eq!(Utc.civil(1_709_164_800), Some(midnight(2024, 2, 29)));
        assert_eq!(Utc.unix(&midnight(2026, 4, 31)), None);
        assert_eq!(Utc.civil(1_777_593_600), Some(midnight(2026, 5, 1)));
        assert_eq!(Utc.civil(1_798_761_600), Some(midnight(2027, 1, 1)));
        for beyond in [
            midnight(2026, 0, 1),
            midnight(2026, 13, 1),
            midnight(2026, 1, 0),
            midnight(2026, 1, 32),
            Civil {
                minute: 60,
                ..midnight(2026, 1, 1)
            },
            Civil {
                second: 60,
                ..midnight(2026, 1, 1)
            },
        ] {
            assert_eq!(Utc.unix(&beyond), None, "{beyond:?}");
        }
    }

    /// Boundary: the first second of the year 0, the first a `Civil`
    /// holds, and the second before it; the last second jiff's instants
    /// hold, 9999-12-30 22:00:00 UTC, and the one after it; a year past
    /// jiff's calendar and one past an `i16`. The oracle is Python's
    /// `calendar.timegm` for 0001-01-01, less the 366 days of the leap year
    /// 0.
    #[test]
    fn utc_holds_the_years_0_to_9999() {
        assert_eq!(Utc.unix(&midnight(0, 1, 1)), Some(-62_167_219_200));
        assert_eq!(Utc.civil(-62_167_219_200), Some(midnight(0, 1, 1)));
        assert_eq!(Utc.civil(-62_167_219_201), None);
        let last = Civil {
            hour: 22,
            ..midnight(9999, 12, 30)
        };
        assert_eq!(Utc.unix(&last), Some(253_402_207_200));
        assert_eq!(Utc.civil(253_402_207_200), Some(last));
        assert_eq!(Utc.unix(&Civil { second: 1, ..last }), None);
        assert_eq!(Utc.civil(253_402_207_201), None);
        assert_eq!(Utc.unix(&midnight(10_000, 1, 1)), None);
        assert_eq!(Utc.unix(&midnight(u16::MAX, 1, 1)), None);
    }
}
