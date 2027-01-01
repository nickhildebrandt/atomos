// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/amz_date.rs`; a date that is no
//! instant of the calendar refused where it is read.
//!
//! The time a request was signed, `X-Amz-Date`: ISO 8601's basic format in
//! UTC, `20130524T000000Z`, as `SigV4` writes it and nothing looser.
//!
//! s3s-sigv4's grammar takes any digits and leaves the calendar to a later
//! `to_time` that can fail; here a date that is no instant of the calendar
//! -- the 30th of February, the 61st second -- is refused where it is
//! read, so that a value of this type always is a time.

use std::fmt;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::Offset;

/// A time a request was signed at, to the second, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AmzDate {
    /// The instant.
    instant: Timestamp,
}

atomos_error::error! {
    /// The text is no `YYYYMMDDTHHMMSSZ`, or names no instant of the calendar.
    #[error("a date is written YYYYMMDDTHHMMSSZ in UTC, an instant of the calendar")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed;
}

impl AmzDate {
    /// The date `text` writes.
    ///
    /// # Errors
    ///
    /// [`Malformed`], for anything but sixteen bytes of eight digits, `T`,
    /// six digits and `Z` that name an instant of the proleptic Gregorian
    /// calendar the workspace's time holds: from the year 1 to
    /// 9999-12-30T22:00:00Z.
    pub fn read(text: &[u8]) -> Result<Self, Malformed> {
        let [
            y0,
            y1,
            y2,
            y3,
            mo0,
            mo1,
            d0,
            d1,
            b'T',
            h0,
            h1,
            mi0,
            mi1,
            s0,
            s1,
            b'Z',
        ] = *text
        else {
            return Err(Malformed);
        };
        let year = i16::from(two(y0, y1)?) * 100 + i16::from(two(y2, y3)?);
        if year == 0 {
            return Err(Malformed);
        }
        let (month, day) = (two(mo0, mo1)?, two(d0, d1)?);
        let (hour, minute, second) = (two(h0, h1)?, two(mi0, mi1)?, two(s0, s1)?);
        let civil =
            DateTime::new(year, month, day, hour, minute, second, 0).map_err(|_| Malformed)?;
        let instant = Offset::UTC.to_timestamp(civil).map_err(|_| Malformed)?;
        Ok(Self { instant })
    }

    /// The date of an instant, to its second: what a test signs a request
    /// with, and the service's clock compared.
    #[must_use]
    pub fn of(instant: Timestamp) -> Self {
        Self {
            instant: Timestamp::from_second(instant.as_second()).unwrap_or(instant),
        }
    }

    /// The instant.
    #[must_use]
    pub fn instant(self) -> Timestamp {
        self.instant
    }

    /// The day alone, `YYYYMMDD`: the first part of a credential's scope.
    #[must_use]
    pub fn day(self) -> String {
        let written = self.to_string();
        written[..8].to_owned()
    }
}

impl fmt::Display for AmzDate {
    /// `YYYYMMDDTHHMMSSZ`, as [`AmzDate::read`] reads it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let civil = Offset::UTC.to_datetime(self.instant);
        write!(
            formatter,
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            civil.year(),
            civil.month(),
            civil.day(),
            civil.hour(),
            civil.minute(),
            civil.second()
        )
    }
}

/// The number two ASCII digits write, `high` the tens: at most 99.
fn two(high: u8, low: u8) -> Result<i8, Malformed> {
    if !high.is_ascii_digit() || !low.is_ascii_digit() {
        return Err(Malformed);
    }
    i8::try_from((high - b'0') * 10 + (low - b'0')).map_err(|_| Malformed)
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use proptest::prelude::*;

    use super::{AmzDate, Malformed};

    #[test]
    fn aws_s_example_date_is_the_instant_it_names() {
        // Partition: a valid date. Oracle: AWS's SigV4 examples, whose
        // requests are signed at 2013-05-24T00:00:00Z (Unix 1369353600).
        let date = AmzDate::read(b"20130524T000000Z").expect("read");
        assert_eq!(date.instant().as_second(), 1_369_353_600);
        assert_eq!(date.to_string(), "20130524T000000Z");
        assert_eq!(date.day(), "20130524");
    }

    #[test]
    fn a_date_that_is_no_instant_of_the_calendar_is_refused() {
        // Partition: well-formed digits naming no instant. Oracle: the
        // Gregorian calendar (no 29 February 2023, no hour 24, no second
        // 60, no month 13, no year 0).
        for text in [
            &b"20230229T000000Z"[..],
            b"20230101T240000Z",
            b"20230101T000060Z",
            b"20231301T000000Z",
            b"20230100T000000Z",
            b"00000101T000000Z",
        ] {
            assert_eq!(AmzDate::read(text), Err(Malformed), "{text:?}");
        }
    }

    #[test]
    fn a_date_of_another_shape_is_refused() {
        // Partition: the shape. Oracle: SigV4's `YYYYMMDD'T'HHMMSS'Z'`.
        for text in [
            &b""[..],
            b"20130524T000000",
            b"20130524T000000Z0",
            b"20130524t000000Z",
            b"20130524T000000z",
            b"2013-05-24T00:00:00Z",
            b"2013052AT000000Z",
            b"+0130524T000000Z",
            b"20130524T0000 0Z",
        ] {
            assert_eq!(AmzDate::read(text), Err(Malformed), "{text:?}");
        }
    }

    #[test]
    fn the_first_and_last_instants_the_workspace_s_time_holds_are_read() {
        // Boundary: jiff's timestamps end at 9999-12-30T22:00:00Z, a day
        // before the largest date four digits write; past it a date is no
        // instant and is refused.
        let date = AmzDate::read(b"99991230T220000Z").expect("read");
        assert_eq!(date.to_string(), "99991230T220000Z");
        assert_eq!(AmzDate::read(b"99991230T220001Z"), Err(Malformed));
        assert_eq!(AmzDate::read(b"99991231T235959Z"), Err(Malformed));
        let first = AmzDate::read(b"00010101T000000Z").expect("read");
        assert_eq!(first.to_string(), "00010101T000000Z");
    }

    #[test]
    fn the_date_of_an_instant_drops_its_fraction_of_a_second() {
        let instant = Timestamp::new(1_369_353_600, 999_999_999).expect("an instant");
        let date = AmzDate::of(instant);
        assert_eq!(date.instant().as_second(), 1_369_353_600);
        assert_eq!(date.instant().subsec_nanosecond(), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_date_written_reads_back_to_itself(second in 0_i64..=253_402_207_200) {
            // Property: write then read is the identity on whole seconds
            // from 1970 to the last instant jiff holds.
            let date = AmzDate::of(Timestamp::from_second(second).expect("an instant"));
            let written = date.to_string();
            prop_assert_eq!(AmzDate::read(written.as_bytes()), Ok(date));
        }

        #[test]
        fn any_text_is_read_or_refused_without_a_panic(text in proptest::collection::vec(any::<u8>(), 0..24)) {
            // Property: a date read writes back to the very text read.
            if let Ok(date) = AmzDate::read(&text) {
                let written = date.to_string();
                prop_assert_eq!(written.as_bytes(), &text[..]);
            }
        }
    }
}
