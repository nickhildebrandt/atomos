// SPDX-License-Identifier: Apache-2.0

//! The moments MET Norway names: a step's time and the model run's, as
//! RFC 3339 writes them at UTC (`2026-12-21T01:00:00Z`), and the HTTP dates
//! of its `Expires`, `Date` and `Last-Modified` (RFC 9110, 5.6.7) -- each
//! read to seconds since 1970, the HTTP dates by the one reader atomos has
//! ([`atomos_https::http_date`]), the days of a date counted by its
//! calendar ([`atomos_https::days_since_1970`]) -- and the moments of the
//! machine's clock and of a file, in the same seconds.

use std::time::{Duration, SystemTime};

/// The earliest year read: none of MET's moments is before 1970.
const FIRST_YEAR: u64 = 1970;

/// The latest year read.
const LAST_YEAR: u64 = 9999;

/// `text`, `width` decimal digits and nothing else, as a number.
fn digits(text: &[u8], width: usize) -> Option<u64> {
    if text.len() != width || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        text.iter()
            .fold(0, |number, digit| number * 10 + u64::from(digit - b'0')),
    )
}

/// The moment `text` names, `YYYY-MM-DDTHH:MM:SSZ` -- RFC 3339 at UTC
/// without a fraction, as MET writes every moment -- in seconds since 1970;
/// none for any other text, a date its month does not have, or a year
/// outside 1970 to 9999.
#[must_use]
pub fn moment(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let [
        y1,
        y2,
        y3,
        y4,
        b'-',
        m1,
        m2,
        b'-',
        d1,
        d2,
        b'T',
        h1,
        h2,
        b':',
        n1,
        n2,
        b':',
        s1,
        s2,
        b'Z',
    ] = bytes
    else {
        return None;
    };
    let year = digits(&[*y1, *y2, *y3, *y4], 4)?;
    if !(FIRST_YEAR..=LAST_YEAR).contains(&year) {
        return None;
    }
    let days =
        atomos_https::days_since_1970(year, digits(&[*m1, *m2], 2)?, digits(&[*d1, *d2], 2)?)?;
    let (hour, minute, second) = (
        digits(&[*h1, *h2], 2)?,
        digits(&[*n1, *n2], 2)?,
        digits(&[*s1, *s2], 2)?,
    );
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    i64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second).ok()
}

/// The moment the HTTP date `text` names, in seconds since 1970, read
/// at `now` -- an RFC 850 date's year of two digits is the one within
/// fifty years of it -- and none for a number of seconds, which is no
/// date, or anything else.
#[must_use]
pub fn http_date(text: &str, now: i64) -> Option<i64> {
    atomos_https::http_date(text, now.max(0).unsigned_abs()).map(u64::cast_signed)
}

/// `moment` in seconds since 1970, a moment before it negative.
#[must_use]
pub fn since_1970(moment: SystemTime) -> i64 {
    match moment.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => after.as_secs().cast_signed(),
        Err(before) => -before.duration().as_secs().cast_signed(),
    }
}

/// The moment `seconds` since 1970, the inverse of [`since_1970`].
#[must_use]
pub fn at(seconds: i64) -> SystemTime {
    let distance = Duration::from_secs(seconds.unsigned_abs());
    if seconds < 0 {
        SystemTime::UNIX_EPOCH - distance
    } else {
        SystemTime::UNIX_EPOCH + distance
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use proptest::prelude::*;

    use super::{at, http_date, moment, since_1970};

    #[test]
    fn met_s_moments_are_read_to_seconds_since_1970() {
        assert_eq!(moment("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(moment("2026-12-21T01:00:00Z"), Some(1_797_814_800));
        assert_eq!(moment("2028-02-29T23:59:59Z"), Some(1_835_481_599));
        for refused in [
            "2026-12-21T01:00:00",
            "2026-12-21T01:00:00.5Z",
            "2026-12-21 01:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-21T24:00:00Z",
            "2026-12-21T23:60:00Z",
            "2026-12-21T23:00:60Z",
            "1969-12-31T23:59:59Z",
            "+026-12-21T01:00:00Z",
            "",
        ] {
            assert_eq!(moment(refused), None, "{refused}");
        }
        assert_eq!(moment("9999-12-31T23:59:59Z"), Some(253_402_300_799));
    }

    #[test]
    fn a_moment_of_the_clock_is_its_seconds_since_1970_before_it_too() {
        assert_eq!(since_1970(SystemTime::UNIX_EPOCH), 0);
        assert_eq!(at(0), SystemTime::UNIX_EPOCH);
        assert_eq!(since_1970(at(1_797_816_664)), 1_797_816_664);
        // A clock set before 1970.
        assert!(at(-5) < SystemTime::UNIX_EPOCH);
        assert_eq!(since_1970(at(-5)), -5);
        assert_eq!(
            at(5)
                .duration_since(at(-5))
                .map(|apart| apart.as_secs())
                .ok(),
            Some(10)
        );
    }

    #[test]
    fn an_http_date_is_read_and_a_number_of_seconds_is_none() {
        /// A moment of 2026.
        const NOW: i64 = 1_797_816_664;
        assert_eq!(
            http_date("Mon, 21 Dec 2026 01:37:13 GMT", NOW),
            Some(1_797_817_033)
        );
        assert_eq!(
            http_date(" Mon, 21 Dec 2026 01:37:13 GMT ", NOW),
            Some(1_797_817_033)
        );
        // RFC 850's two digits are this century's, read now; a clock
        // before 1970 reads them as 1970 does.
        assert_eq!(
            http_date("Monday, 21-Dec-26 01:37:13 GMT", NOW),
            Some(1_797_817_033)
        );
        assert_eq!(http_date("Monday, 21-Dec-26 01:37:13 GMT", -1), None);
        for text in ["0", "-1", "", "soon"] {
            assert_eq!(http_date(text, NOW), None, "{text:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_moment_written_reads_back_as_itself(seconds in 0_i64..253_402_300_800) {
            let days = seconds.div_euclid(86_400);
            let clock = seconds.rem_euclid(86_400);
            // The date of `days` by Hinnant's inverse.
            let shifted = days + 719_468;
            let era = shifted.div_euclid(146_097);
            let day_of_era = shifted - era * 146_097;
            let year_of_era =
                (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
            let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
            let shifted_month = (5 * day_of_year + 2) / 153;
            let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
            let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
            let year = year_of_era + era * 400 + i64::from(month <= 2);
            let text = format!(
                "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
                clock / 3_600,
                clock % 3_600 / 60,
                clock % 60
            );
            prop_assert_eq!(moment(&text), Some(seconds), "{}", text);
        }

        #[test]
        fn any_text_is_a_moment_or_none_and_never_a_panic(text in ".{0,24}") {
            let _ = moment(&text);
            let _ = http_date(&text, 1_797_816_664);
        }
    }
}
