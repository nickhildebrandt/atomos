// SPDX-License-Identifier: Apache-2.0

//! A moment as a directory entry holds one (fatgen103, "Date and Time
//! Formats"): a date of the year counted from 1980 in seven bits, the
//! month and the day, and a time of the hour, the minute and the second in
//! two-second steps -- the local time of whoever wrote it, with no zone.
//! So FAT holds 1980-01-01 00:00:00 to 2107-12-31 23:59:58 and nothing
//! else.
//!
//! Only the encoding and its decoder are here: the writer and the editor
//! date every entry FAT's epoch ([`crate::entry::DATE`]), as firmware takes
//! a date and the same on every volume. Turning a moment of the clock into
//! a stamp comes with the first part that writes real dates, over
//! `atomos-calendar`, which the trusted list's port brings, not a count of
//! days of its own.

/// A moment FAT holds, in the local time it is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Stamp {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    /// Even: FAT counts seconds in pairs.
    second: u8,
}

impl Stamp {
    /// FAT's epoch, 1980-01-01 00:00:00: the first moment it holds.
    pub const EPOCH: Self = Self {
        year: 1980,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };

    /// Its date and its time as an entry holds them.
    #[must_use]
    pub fn encoded(self) -> (u16, u16) {
        let date = ((self.year - 1980) << 9) | (u16::from(self.month) << 5) | u16::from(self.day);
        let time = (u16::from(self.hour) << 11)
            | (u16::from(self.minute) << 5)
            | u16::from(self.second / 2);
        (date, time)
    }

    /// The moment an entry's `date` and `time` say: nothing for a field out
    /// of its range -- a month or a day nought, the thirtieth of February,
    /// an hour past 23, a minute or a second past 59.
    #[must_use]
    pub fn decoded(date: u16, time: u16) -> Option<Self> {
        let year = 1980 + (date >> 9);
        let month = u8::try_from((date >> 5) & 0x0F).ok()?;
        let day = u8::try_from(date & 0x1F).ok()?;
        let hour = u8::try_from(time >> 11).ok()?;
        let minute = u8::try_from((time >> 5) & 0x3F).ok()?;
        let second = u8::try_from((time & 0x1F) * 2).ok()?;
        let valid = (1..=12).contains(&month)
            && (1..=days_in(year, month)).contains(&day)
            && hour <= 23
            && minute <= 59
            && second <= 58;
        valid.then_some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }
}

/// How many days the month has.
fn days_in(year: u16, month: u8) -> u8 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
mod tests {
    use super::Stamp;

    /// The last moment FAT holds, 2107-12-31 23:59:58.
    const LAST: Stamp = Stamp {
        year: 2107,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 58,
    };

    /// Verifies: REQ-BOOT-241, REQ-BOOT-242. Technique: boundary. Oracle: specification.
    #[test]
    fn the_first_and_the_last_moment_fat_holds_encode_and_decode() {
        // fatgen103's bit fields, worked by hand: 1980-01-01 is year 0,
        // month 1, day 1; 2107-12-31 23:59:58 is year 127, month 12, day
        // 31, hour 23, minute 59, second 29 pairs.
        assert_eq!(Stamp::EPOCH.encoded(), (0x0021, 0x0000));
        assert_eq!(LAST.encoded(), (0xFF9F, 0xBF7D));
        assert_eq!(Stamp::decoded(0x0021, 0), Some(Stamp::EPOCH));
        assert_eq!(Stamp::decoded(0xFF9F, 0xBF7D), Some(LAST));
    }

    /// Verifies: REQ-BOOT-242. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_field_out_of_its_range_is_no_moment() {
        for (date, time) in [
            (0x0000, 0x0000), // month and day nought
            (0x0020, 0x0000), // day nought
            (0x01A1, 0x0000), // month 13
            (0x285E, 0x0000), // 2000-02-30
            (0x025D, 0x0000), // 1981-02-29
            (0x0021, 0xC000), // hour 24
            (0x0021, 0x0780), // minute 60
            (0x0021, 30),     // second 60
        ] {
            assert_eq!(Stamp::decoded(date, time), None, "{date:#06x} {time:#06x}");
        }
        // 2100 is no leap year, 2000 and 2104 are.
        // 2100-02-29, 2000-02-29 and 2104-02-29.
        assert_eq!(Stamp::decoded(0xF05D, 0), None);
        assert!(Stamp::decoded(0x285D, 0).is_some());
        assert!(Stamp::decoded(0xF85D, 0).is_some());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-241, REQ-BOOT-242. Technique: property. Oracle: relation.
        #[test]
        fn every_date_and_time_that_is_a_moment_encodes_back_to_itself(
            date in proptest::num::u16::ANY,
            time in proptest::num::u16::ANY,
        ) {
            if let Some(stamp) = Stamp::decoded(date, time) {
                proptest::prop_assert_eq!(stamp.encoded(), (date, time));
            }
        }
    }
}
