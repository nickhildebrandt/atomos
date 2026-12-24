// SPDX-License-Identifier: Apache-2.0

//! How long a server that answers 429 or 503 asks to be left alone: its
//! `Retry-After` read (RFC 9110, 10.2.3) -- seconds, or an HTTP date in
//! any of the three forms RFC 9110 section 5.6.7 has a recipient read --
//! for every client that honours one: a feed's fetcher and the build's
//! fetch scheduler alike. The HTTP date itself is read by [`http_date`],
//! for a client that reads one elsewhere -- `Expires`, `Date`,
//! `Last-Modified` -- and the days since 1970 it is counted in by
//! [`days_since_1970`], for a client that reads another kind of date.

/// The months as an HTTP date names them.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The days of the week as an IMF-fixdate and an asctime date name them,
/// from Monday.
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// The days of the week as an RFC 850 date names them, from Monday.
const LONG_DAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// How many seconds after `now` a `Retry-After` of `text` names: its
/// seconds, or the moment of its HTTP date, at the least none. The date in
/// any of RFC 9110 section 5.6.7's forms -- the IMF-fixdate a sender
/// writes, `Sun, 06 Nov 1994 08:49:37 GMT`, and the two obsolete ones a
/// recipient reads, RFC 850's `Sunday, 06-Nov-94 08:49:37 GMT` and C's
/// asctime, `Sun Nov  6 08:49:37 1994` -- each field of its width, its
/// day of the week a name of the seven, which is not held to the date, as
/// Go's reader does not hold it either. None for anything else, a year
/// before 1970 or after 9999 included.
#[must_use]
pub fn retry_after(text: &str, now: u64) -> Option<u64> {
    let text = text.trim();
    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse().ok();
    }
    Some(http_date(text, now)?.saturating_sub(now))
}

/// The moment the HTTP date `text` names, in seconds since 1970, read
/// `now` seconds after 1970: any of RFC 9110 section 5.6.7's three forms,
/// as [`retry_after`] reads them, the space around it aside -- an RFC 850
/// date's year of two digits taken for the one within fifty years of
/// `now`'s, as that section says. None for anything else, a number of
/// seconds or a year before 1970 or after 9999 included.
#[must_use]
pub fn http_date(text: &str, now: u64) -> Option<u64> {
    let text = text.trim();
    imf_fixdate(text)
        .or_else(|| rfc_850(text, now))
        .or_else(|| asctime(text))
}

/// The moment an IMF-fixdate names, `Sun, 06 Nov 1994 08:49:37 GMT`.
fn imf_fixdate(text: &str) -> Option<u64> {
    let (name, date) = text.split_once(", ")?;
    let fields: Vec<&str> = date.split(' ').collect();
    let [day, month, year, clock, "GMT"] = fields.as_slice() else {
        return None;
    };
    if !DAYS.contains(&name) {
        return None;
    }
    moment(digits(year, 4)?, month, digits(day, 2)?, clock)
}

/// The moment an RFC 850 date names, `Sunday, 06-Nov-94 08:49:37 GMT`: its
/// year of two digits taken for the one within fifty years of `now`'s, as
/// RFC 9110 section 5.6.7 says.
fn rfc_850(text: &str, now: u64) -> Option<u64> {
    let (name, date) = text.split_once(", ")?;
    let fields: Vec<&str> = date.split(' ').collect();
    let [date, clock, "GMT"] = fields.as_slice() else {
        return None;
    };
    let parts: Vec<&str> = date.split('-').collect();
    let [day, month, year] = parts.as_slice() else {
        return None;
    };
    if !LONG_DAYS.contains(&name) {
        return None;
    }
    moment(
        century(digits(year, 2)?, now),
        month,
        digits(day, 2)?,
        clock,
    )
}

/// The moment an asctime date names, `Sun Nov  6 08:49:37 1994`: a day of
/// the month below ten a space and its digit, or two digits.
fn asctime(text: &str) -> Option<u64> {
    let fields: Vec<&str> = text.split(' ').collect();
    let (name, month, day, clock, year) = match fields.as_slice() {
        [name, month, "", day, clock, year] => (name, month, digits(day, 1)?, clock, year),
        [name, month, day, clock, year] => (name, month, digits(day, 2)?, clock, year),
        _ => return None,
    };
    if !DAYS.contains(name) {
        return None;
    }
    moment(digits(year, 4)?, month, day, clock)
}

/// The number `field` writes in exactly `width` decimal digits.
fn digits(field: &str, width: usize) -> Option<u64> {
    (field.len() == width && field.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| field.parse().ok())
        .flatten()
}

/// The seconds from 1970 to `year`, `month` -- its name -- and `day`, at
/// `clock`, `hh:mm:ss`, a leap second's `:60` included: none for a date or
/// a time that is not one, or a year outside 1970 to 9999.
fn moment(year: u64, month: &str, day: u64, clock: &str) -> Option<u64> {
    let month = MONTHS.iter().position(|name| *name == month)? as u64 + 1;
    let clock: Vec<&str> = clock.split(':').collect();
    let [hour, minute, second] = clock.as_slice() else {
        return None;
    };
    let (hour, minute, second) = (digits(hour, 2)?, digits(minute, 2)?, digits(second, 2)?);
    if hour > 23 || minute > 59 || second > 60 || !(1970..=9999).contains(&year) {
        return None;
    }
    let days = days_since_1970(year, month, day)?;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// The year a two-digit `year` names, `now` seconds after 1970: of those
/// that end in its digits, the one no more than fifty years after `now`'s
/// and less than fifty before it.
fn century(year: u64, now: u64) -> u64 {
    let current = year_of(now / 86_400);
    let named = current - current % 100 + year;
    if named > current + 50 {
        named - 100
    } else if named + 50 <= current {
        named + 100
    } else {
        named
    }
}

/// The year of the day `days` after 1970-01-01, by Howard Hinnant's
/// algorithm.
fn year_of(days: u64) -> u64 {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    // A year begins in March here: January and February are the next's.
    year_of_era + era * 400 + u64::from(shifted_month >= 10)
}

/// The days from 1970-01-01 to the date of `year`, `month` (1 to 12) and
/// `day`, by Howard Hinnant's algorithm: none for a day its month does not
/// have, or a date before 1970.
#[must_use]
pub fn days_since_1970(year: u64, month: u64, day: u64) -> Option<u64> {
    let lengths = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let length =
        lengths.get(usize::try_from(month).ok()?.checked_sub(1)?)? + u64::from(leap && month == 2);
    if day == 0 || day > length {
        return None;
    }
    // January and February count in the year before, which year 0 has
    // none of.
    let shifted = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = shifted / 400;
    let year_of_era = shifted - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * 146_097 + day_of_era).checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        DAYS, LONG_DAYS, MONTHS, century, days_since_1970, http_date, retry_after, year_of,
    };

    /// 2026-12-15 00:00:00 UTC.
    const DECEMBER: u64 = 1_797_292_800;

    #[test]
    fn a_retry_after_is_its_seconds_or_the_moment_of_its_date() {
        assert_eq!(retry_after("120", 0), Some(120));
        assert_eq!(retry_after(" 0 ", 0), Some(0));
        assert_eq!(
            retry_after("Tue, 15 Dec 2026 00:00:00 GMT", DECEMBER - 60),
            Some(60)
        );
        assert_eq!(retry_after("Thu, 01 Jan 1970 00:00:00 GMT", 5), Some(0));
        assert_eq!(
            retry_after("Sun, 29 Feb 2032 12:00:00 GMT", 0),
            Some(1_961_668_800)
        );
        // RFC 9110's own example, in each of its three forms.
        for text in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun Nov 06 08:49:37 1994",
        ] {
            assert_eq!(retry_after(text, 784_111_777 - 7), Some(7), "{text:?}");
        }
        assert_eq!(
            retry_after("Tue Dec 15 00:00:00 2026", DECEMBER - 1),
            Some(1)
        );
        for text in [
            "",
            "-1",
            "+1",
            "soon",
            "99999999999999999999999",
            "15 Dec 2026 00:00:00 GMT",
            "Tue, 15 Dec 2026 00:00:00 UTC",
            "Tue, 15 Dek 2026 00:00:00 GMT",
            "Tue, 32 Dec 2026 00:00:00 GMT",
            "Tue, 29 Feb 2026 00:00:00 GMT",
            "Tue, 00 Dec 2026 00:00:00 GMT",
            "Tue, 15 Dec 2026 24:00:00 GMT",
            "Tue, 15 Dec 2026 00:60:00 GMT",
            "Tue, 15 Dec 2026 00:00:61 GMT",
            "Tue, 15 Dec 2026 00:00 GMT",
            "Tue, 15 Dec 1969 00:00:00 GMT",
            "Tue, 15 Dec 2026 +0:00:00 GMT",
            "Tue, x Dec 2026 00:00:00 GMT",
            "Tue, 5 Dec 2026 00:00:00 GMT",
            "Tue, 15 Dec 26 00:00:00 GMT",
            "Tue, 15 Dec 2026 0:00:00 GMT",
            "Tuesday, 15 Dec 2026 00:00:00 GMT",
            "Xyz, 15 Dec 2026 00:00:00 GMT",
            "Tue, 15-Dec-26 00:00:00 GMT",
            "Tuesday, 15-Dec-2026 00:00:00 GMT",
            "Tuesday, 15-Dec-26 00:00:00 UTC",
            "Tuesday, 15-Dec 00:00:00 GMT",
            "Tuesday, 5-Dec-26 00:00:00 GMT",
            "Tue Dec 15 00:00:00 26",
            "Tue Dec  15 00:00:00 2026",
            "Tue Dec 5 00:00:00 2026",
            "Tuesday Dec 15 00:00:00 2026",
            "Tue Dec 15 00:00:00 2026 GMT",
            "Tue Dec 15 00:00:00",
        ] {
            assert_eq!(retry_after(text, 0), None, "{text:?}");
        }
    }

    #[test]
    fn a_two_digit_year_is_the_one_within_fifty_years_of_now() {
        let in_2026 = DECEMBER;
        assert_eq!(century(26, in_2026), 2026);
        assert_eq!(century(76, in_2026), 2076);
        assert_eq!(century(77, in_2026), 1977);
        assert_eq!(century(94, in_2026), 1994);
        assert_eq!(century(0, in_2026), 2000);
        // In 2080, `10` is thirty years ahead, not seventy behind.
        let in_2080 = 3_471_292_800;
        assert_eq!(year_of(in_2080 / 86_400), 2080);
        assert_eq!(century(10, in_2080), 2110);
        assert_eq!(century(31, in_2080), 2031);
        assert_eq!(century(30, in_2080), 2130);
        // The first of January and the last of February belong to their
        // own year.
        assert_eq!(year_of(0), 1970);
        assert_eq!(year_of(DECEMBER / 86_400 + 17), 2027);
        assert_eq!(year_of(59 + 365 * 2), 1972);
        // A date of 1969 is before what a moment here can be.
        assert_eq!(retry_after("Wednesday, 31-Dec-69 23:59:59 GMT", 0), None);
        assert_eq!(
            retry_after("Tuesday, 15-Dec-26 00:00:00 GMT", DECEMBER - 2),
            Some(2)
        );
    }

    #[test]
    fn an_http_date_is_its_moment_and_a_number_of_seconds_none() {
        assert_eq!(
            http_date(" Tue, 15 Dec 2026 00:00:00 GMT ", 0),
            Some(DECEMBER)
        );
        assert_eq!(
            http_date("Tue Dec 15 00:00:00 2026", DECEMBER),
            Some(DECEMBER)
        );
        for text in ["", "0", "120", "-1", "soon"] {
            assert_eq!(http_date(text, DECEMBER), None, "{text:?}");
        }
        // An RFC 850 year is read against now: `26` is 2026 in 2026 and
        // 1926 -- before any moment here -- in 1970; `77` is 1977 in 2026
        // and 2077 in 2050.
        let rfc_850 = "Tuesday, 15-Dec-26 00:00:00 GMT";
        assert_eq!(http_date(rfc_850, DECEMBER), Some(DECEMBER));
        assert_eq!(http_date(rfc_850, 0), None);
        let in_2050 = 2_524_608_000;
        assert_eq!(
            http_date("Wednesday, 15-Dec-77 00:00:00 GMT", DECEMBER),
            Some(250_992_000)
        );
        assert_eq!(
            http_date("Wednesday, 15-Dec-77 00:00:00 GMT", in_2050),
            Some(3_406_752_000)
        );
    }

    #[test]
    fn a_date_is_its_days_since_1970_and_one_its_month_lacks_none() {
        assert_eq!(days_since_1970(1970, 1, 1), Some(0));
        assert_eq!(days_since_1970(2026, 12, 15), Some(DECEMBER / 86_400));
        assert_eq!(days_since_1970(2000, 2, 29), Some(11_016));
        assert_eq!(days_since_1970(2100, 2, 29), None);
        assert_eq!(days_since_1970(2026, 0, 1), None);
        assert_eq!(days_since_1970(2026, 13, 1), None);
        assert_eq!(days_since_1970(2026, 12, 0), None);
        assert_eq!(days_since_1970(1969, 12, 31), None);
        assert_eq!(days_since_1970(0, 1, 1), None);
        assert_eq!(days_since_1970(0, 3, 1), None);
    }

    /// The year, month and day of the day `days` after 1970-01-01, and its
    /// day of the week from Monday: the reference the reader is held to,
    /// counted a day at a time.
    fn civil(days: u64) -> (u64, usize, u64, usize) {
        let (mut year, mut left) = (1970, days);
        loop {
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let length = if leap { 366 } else { 365 };
            if left < length {
                let lengths = [
                    31,
                    if leap { 29 } else { 28 },
                    31,
                    30,
                    31,
                    30,
                    31,
                    31,
                    30,
                    31,
                    30,
                    31,
                ];
                let mut month = 0;
                while left >= lengths[month] {
                    left -= lengths[month];
                    month += 1;
                }
                // 1970-01-01 was a Thursday.
                let weekday = usize::try_from((days + 3) % 7).expect("below seven");
                return (year, month, left + 1, weekday);
            }
            left -= length;
            year += 1;
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A moment from 1970 to 9999 written in each of the three forms
        /// is read back as that moment.
        #[test]
        fn a_date_in_each_form_is_read_as_its_moment(
            moment in 0_u64..253_402_300_800,
            before in 0_u64..1_000_000_000,
        ) {
            let (year, month, day, weekday) = civil(moment / 86_400);
            let clock = format!(
                "{:02}:{:02}:{:02}",
                moment % 86_400 / 3600,
                moment % 3600 / 60,
                moment % 60
            );
            let (name, month) = (DAYS[weekday], MONTHS[month]);
            let imf = format!("{name}, {day:02} {month} {year} {clock} GMT");
            let asctime = format!("{name} {month} {day:>2} {clock} {year}");
            let now = moment.saturating_sub(before);
            prop_assert_eq!(retry_after(&imf, now), Some(moment - now), "{}", imf);
            prop_assert_eq!(retry_after(&asctime, now), Some(moment - now), "{}", asctime);
            prop_assert_eq!(year_of(moment / 86_400), year);
            // Two digits of the year: read for the century of `now`, a
            // little before the moment.
            let rfc_850 = format!(
                "{}, {day:02}-{month}-{:02} {clock} GMT",
                LONG_DAYS[weekday],
                year % 100
            );
            prop_assert_eq!(retry_after(&rfc_850, now), Some(moment - now), "{}", rfc_850);
        }

        /// Whatever a server sends and whenever, it is read or not, never
        /// past 9999, and seconds are what they say.
        #[test]
        fn anything_is_read_or_not(text in "[ -~]{0,40}", now in any::<u64>()) {
            if let Some(seconds) = retry_after(&text, now) {
                match text.trim().parse::<u64>() {
                    Ok(said) if text.trim().bytes().all(|byte| byte.is_ascii_digit()) => {
                        prop_assert_eq!(seconds, said);
                    }
                    _ => prop_assert!(seconds <= 253_402_300_800_u64.saturating_sub(now)),
                }
            }
        }
    }
}
