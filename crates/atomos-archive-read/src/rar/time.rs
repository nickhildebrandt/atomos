// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0 by Josh Lambert, under the 2-clause BSD licence
// (its notice is in this crate's ATTRIBUTION.md). Adopted and changed for
// atomos as decision 0339 records.

//! File times as RAR stores them: MS-DOS local times (RAR 4), Unix seconds or Windows FILETIME
//! (RAR 5, UTC).

/// A calendar date and time from an archive. RAR 4 stores local times (the time zone of the
/// computer that made the archive, which the archive does not record); RAR 5 stores UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time {
    /// Year, for example 2004.
    pub year: i32,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of the month, 1 to 31.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
    /// Second, 0 to 59.
    pub second: u8,
    /// Nanoseconds within the second.
    pub nanosecond: u32,
    /// `true` for UTC (RAR 5), `false` for the archiving computer's local time (RAR 4).
    pub utc: bool,
}

/// Days from 1970-01-01 to the proleptic Gregorian `year`, `month` and
/// `day` (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let of_era = year - era * 400;
    let from_march = (month + 9) % 12;
    let of_year = (153 * from_march + 2) / 5 + day - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_cycle - 719_468
}

/// The proleptic Gregorian year, month and day of a day count from
/// 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    // A day count of seconds in an i64 over 86,400: no overflow.
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let of_cycle = shifted - era * 146_097;
    let of_era = (of_cycle - of_cycle / 1460 + of_cycle / 36_524 - of_cycle / 146_096) / 365;
    let of_year = of_cycle - (365 * of_era + of_era / 4 - of_era / 100);
    let from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * from_march + 2) / 5 + 1;
    let month = if from_march < 10 {
        from_march + 3
    } else {
        from_march - 9
    };
    (of_era + era * 400 + i64::from(month <= 2), month, day)
}

impl Time {
    /// The time `seconds` after 1970-01-01 and `nanosecond` more (held
    /// below a second), in the zone `utc` names: `None` past an `i32`
    /// year.
    pub(crate) fn from_unix(seconds: i64, nanosecond: u32, utc: bool) -> Option<Self> {
        let of_day = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
        Some(Self {
            year: i32::try_from(year).ok()?,
            month: u8::try_from(month).ok()?,
            day: u8::try_from(day).ok()?,
            hour: u8::try_from(of_day / 3600).ok()?,
            minute: u8::try_from(of_day / 60 % 60).ok()?,
            second: u8::try_from(of_day % 60).ok()?,
            nanosecond: nanosecond.min(999_999_999),
            utc,
        })
    }

    /// The seconds since 1970-01-01 of these fields, read in the zone
    /// they are in.
    pub(crate) fn to_unix(self) -> i64 {
        days_from_civil(
            i64::from(self.year),
            i64::from(self.month),
            i64::from(self.day),
        ) * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    /// The MS-DOS date and time `packed` (two seconds' resolution, local
    /// time), as RAR 4 stores them. libarchive's `get_time` reads the same
    /// fields; fields out of their range are carried over as `mktime`
    /// carries them.
    pub(crate) fn from_dos(packed: u32) -> Option<Self> {
        let second = 2 * i64::from(packed & 0x1f);
        let minute = i64::from((packed >> 5) & 0x3f);
        let hour = i64::from((packed >> 11) & 0x1f);
        let day = i64::from((packed >> 16) & 0x1f);
        let month = i64::from((packed >> 21) & 0x0f) - 1;
        let year = i64::from((packed >> 25) & 0x7f) + 1980;
        // mktime carries over: month 0 is December of the year before, day
        // 0 the last day of the month before.
        let days =
            days_from_civil(year + month.div_euclid(12), month.rem_euclid(12) + 1, 1) + day - 1;
        Self::from_unix(days * 86_400 + hour * 3600 + minute * 60 + second, 0, false)
    }

    /// The Windows FILETIME `intervals`, 100-nanosecond intervals since
    /// 1601-01-01 UTC.
    pub(crate) fn from_filetime(intervals: u64) -> Option<Self> {
        /// Seconds from 1601-01-01 to 1970-01-01.
        const FROM_1601: i64 = 11_644_473_600;
        let seconds = i64::try_from(intervals / 10_000_000).ok()? - FROM_1601;
        let nanosecond = u32::try_from(intervals % 10_000_000).ok()? * 100;
        Self::from_unix(seconds, nanosecond, true)
    }
}

#[cfg(test)]
mod tests {
    use super::Time;

    /// A time's year, month, day, hour, minute, second and nanosecond,
    /// and whether it is UTC.
    type Fields = (i32, u8, u8, u8, u8, u8, u32, bool);

    /// The fields of `time`.
    fn fields(time: Option<Time>) -> Option<Fields> {
        time.map(|time| {
            (
                time.year,
                time.month,
                time.day,
                time.hour,
                time.minute,
                time.second,
                time.nanosecond,
                time.utc,
            )
        })
    }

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
    }

    #[test]
    fn unix_seconds_and_filetimes_are_read_to_the_nanosecond() {
        assert_eq!(
            fields(Time::from_unix(0, 0, true)),
            Some((1970, 1, 1, 0, 0, 0, 0, true))
        );
        assert_eq!(
            fields(Time::from_unix(951_782_400, 5_000, true)),
            Some((2000, 2, 29, 0, 0, 0, 5_000, true))
        );
        assert_eq!(
            fields(Time::from_unix(-1, 2_000_000_000, true)),
            Some((1969, 12, 31, 23, 59, 59, 999_999_999, true))
        );
        // 2001-09-09T01:46:40Z as FILETIME.
        let intervals = (1_000_000_000u64 + 11_644_473_600) * 10_000_000 + 1234;
        assert_eq!(
            fields(Time::from_filetime(intervals)),
            Some((2001, 9, 9, 1, 46, 40, 123_400, true))
        );
        assert_eq!(
            Time::from_unix(1_700_000_000, 0, true).map(Time::to_unix),
            Some(1_700_000_000)
        );
    }

    #[test]
    fn a_time_past_an_i32_year_is_none() {
        assert_eq!(Time::from_unix(i64::MAX, 0, true), None);
        assert_eq!(Time::from_unix(i64::MIN, 0, true), None);
        assert_eq!(
            fields(Time::from_filetime(u64::MAX)).map(|time| time.0),
            Some(60_056)
        );
    }
}
