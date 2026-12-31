// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! HTTP's dates (RFC 9110 section 5.6.7) and the `Retry-After` that names
//! one or a number of seconds (section 10.2.3), read and written without
//! any input or output and without a clock: the moment a reader is told
//! `now` is its caller's.
//!
//! How long a server that answers 429 or 503 asks to be left alone is read
//! by [`retry_after`] for every client that honours one -- a feed's fetcher,
//! the build's fetch scheduler, ACME's client alike. The date itself is read
//! by [`http_date`], in any of the three forms section 5.6.7 has a recipient
//! read, for a client that reads one elsewhere -- `Expires`, `Date`,
//! `Last-Modified` -- and by [`imf_fixdate`] for one that takes the form
//! every sender must write and no obsolete one (decision 0147). A server
//! writes that form by [`imf_fixdate_written`]: `Date`, `Last-Modified`,
//! `Retry-After`.
//!
//! The calendar is jiff's, atomos's one time home (decision 0107, amended
//! 2026-12-25): the readers read the fields and count no day themselves, and
//! the writer is jiff's own printer of the form. The readers are atomos's
//! own because jiff reads neither obsolete form a recipient must read.

use jiff::Timestamp;
use jiff::civil::{Date, Time, date};
use jiff::fmt::rfc2822::DateTimePrinter;
use jiff::tz::Offset;

/// The first day the count of days starts from.
const EPOCH: Date = date(1970, 1, 1);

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
    fixdate(text, false)
        .or_else(|| rfc_850(text, now))
        .or_else(|| asctime(text))
}

/// The moment, in seconds since 1970, an IMF-fixdate names, `Sun, 06 Nov
/// 1994 08:49:37 GMT`, the space around it aside: the form RFC 9110
/// section 5.6.7 has every sender write, its day of the week the date's
/// own, as a sender writes it. None for anything else -- the obsolete RFC
/// 850 and asctime forms, a day of the week another than the date's, and a
/// year before 1970 or after 9999 among it: for a caller that takes a date
/// in no other form (decision 0147).
#[must_use]
pub fn imf_fixdate(text: &str) -> Option<u64> {
    fixdate(text.trim(), true)
}

/// The IMF-fixdate of the moment `moment` seconds after 1970, `Sun, 06 Nov
/// 1994 08:49:37 GMT`: the form RFC 9110 section 5.6.7 has every sender
/// write, 29 characters, as jiff's printer writes it, which [`imf_fixdate`]
/// reads back as `moment`. None for a moment past the last jiff holds,
/// 9999-12-30 22:00 UTC.
#[must_use]
pub fn imf_fixdate_written(moment: u64) -> Option<String> {
    // Every moment after 1970 is of a year jiff's printer writes: it
    // refuses a negative year alone.
    let moment = Timestamp::from_second(i64::try_from(moment).ok()?).ok()?;
    DateTimePrinter::new()
        .timestamp_to_rfc9110_string(&moment)
        .ok()
}

/// The moment an IMF-fixdate names, `Sun, 06 Nov 1994 08:49:37 GMT`: its
/// day of the week one of the seven, and the date's own where `weekday`.
fn fixdate(text: &str, weekday: bool) -> Option<u64> {
    let (name, date) = text.split_once(", ")?;
    let fields: Vec<&str> = date.split(' ').collect();
    let [day, month, year, clock, "GMT"] = fields.as_slice() else {
        return None;
    };
    if !DAYS.contains(&name) {
        return None;
    }
    let date = calendar(digits(year, 4)?, month, digits(day, 2)?)?;
    let moment = moment(date, clock)?;
    // The date's own day of the week, by jiff's calendar, from Monday.
    let own = DAYS.get(usize::from(
        date.weekday().to_monday_zero_offset().unsigned_abs(),
    ));
    (!weekday || own == Some(&name)).then_some(moment)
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
    let date = calendar(century(digits(year, 2)?, now), month, digits(day, 2)?)?;
    moment(date, clock)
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
    moment(calendar(digits(year, 4)?, month, day)?, clock)
}

/// The number `field` writes in exactly `width` decimal digits.
fn digits(field: &str, width: usize) -> Option<u64> {
    (field.len() == width && field.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| field.parse().ok())
        .flatten()
}

/// The date of `year`, `month` -- its name -- and `day`: none for one the
/// calendar lacks, or a year outside 1970 to 9999.
fn calendar(year: u64, month: &str, day: u64) -> Option<Date> {
    let month = MONTHS.iter().position(|name| *name == month)? + 1;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let (year, month, day) = (
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
    );
    Date::new(year, month, day).ok()
}

/// The seconds from 1970 to `date` at `clock`, `hh:mm:ss`, a leap second's
/// `:60` included: none for a time that is not one.
fn moment(date: Date, clock: &str) -> Option<u64> {
    let clock: Vec<&str> = clock.split(':').collect();
    let [hour, minute, second] = clock.as_slice() else {
        return None;
    };
    let (hour, minute, second) = (digits(hour, 2)?, digits(minute, 2)?, digits(second, 2)?);
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // The minute's first second counted by jiff's civil calendar (decision
    // 0107) -- civil, since a moment's own range ends a day earlier than
    // the calendar's (jiff's last instant is 9999-12-30 22:00 UTC, so that
    // every offset holds it), and 9999-12-31 is a date -- and its seconds
    // after it, a leap second's `:60` the next minute's first.
    let time = Time::new(i8::try_from(hour).ok()?, i8::try_from(minute).ok()?, 0, 0).ok()?;
    let since = date.to_datetime(time).duration_since(EPOCH.at(0, 0, 0, 0));
    Some(u64::try_from(since.as_secs()).ok()? + second)
}

/// The year a two-digit `year` names, `now` seconds after 1970: of those
/// that end in its digits, the one no more than fifty years after `now`'s
/// and less than fifty before it.
fn century(year: u64, now: u64) -> u64 {
    let current = year_of(now);
    let named = current - current % 100 + year;
    if named > current + 50 {
        named - 100
    } else if named + 50 <= current {
        named + 100
    } else {
        named
    }
}

/// The year, UTC, of the moment `now` seconds after 1970: 9999 for any
/// moment past the last the calendar holds.
fn year_of(now: u64) -> u64 {
    let moment = i64::try_from(now)
        .ok()
        .and_then(|now| Timestamp::from_second(now).ok())
        .unwrap_or(Timestamp::MAX);
    // The year of a moment after 1970, and positive.
    u64::from(Offset::UTC.to_datetime(moment).year().unsigned_abs())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        DAYS, LONG_DAYS, MONTHS, century, http_date, imf_fixdate, imf_fixdate_written, retry_after,
        year_of,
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
        assert_eq!(year_of(in_2080), 2080);
        assert_eq!(century(10, in_2080), 2110);
        assert_eq!(century(31, in_2080), 2031);
        assert_eq!(century(30, in_2080), 2130);
        // The first of January and the last of February belong to their
        // own year.
        assert_eq!(year_of(0), 1970);
        assert_eq!(year_of(DECEMBER + 17 * 86_400), 2027);
        assert_eq!(year_of(DECEMBER + 17 * 86_400 - 1), 2026);
        assert_eq!(year_of((59 + 365 * 2) * 86_400), 1972);
        // A moment past the calendar's last is of its last year.
        assert_eq!(year_of(253_402_300_800), 9999);
        assert_eq!(year_of(u64::MAX), 9999);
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

    /// Boundary: the epoch, the leap days the rules of 4, 100 and 400 make
    /// or refuse, the turn of a year and the calendar's last day; the oracle
    /// is the proleptic Gregorian calendar (RFC 9110 section 5.6.7 counts
    /// in it), each moment counted by hand from 1970-01-01.
    #[test]
    fn a_date_is_its_moment_where_its_month_has_its_day() {
        for (text, moment) in [
            ("Thu, 01 Jan 1970 00:00:00 GMT", Some(0)),
            ("Thu, 01 Jan 1970 00:00:60 GMT", Some(60)),
            ("Wed, 31 Dec 1969 23:59:59 GMT", None),
            ("Sat, 28 Feb 1970 23:59:59 GMT", Some(58 * 86_400 + 86_399)),
            ("Sun, 01 Mar 1970 00:00:00 GMT", Some(59 * 86_400)),
            ("Tue, 29 Feb 2000 00:00:00 GMT", Some(11_016 * 86_400)),
            ("Wed, 01 Mar 2000 00:00:00 GMT", Some(11_017 * 86_400)),
            ("Thu, 29 Feb 2024 00:00:00 GMT", Some(19_782 * 86_400)),
            ("Thu, 29 Feb 1900 00:00:00 GMT", None),
            ("Mon, 29 Feb 2100 00:00:00 GMT", None),
            ("Sun, 29 Feb 2026 00:00:00 GMT", None),
            ("Thu, 31 Dec 2026 23:59:59 GMT", Some(1_798_761_599)),
            ("Fri, 01 Jan 2027 00:00:00 GMT", Some(1_798_761_600)),
            ("Thu, 30 Apr 2026 00:00:00 GMT", Some(1_777_507_200)),
            ("Fri, 31 Apr 2026 00:00:00 GMT", None),
            ("Fri, 31 Dec 9999 23:59:59 GMT", Some(253_402_300_799)),
            ("Sat, 01 Jan 0000 00:00:00 GMT", None),
        ] {
            assert_eq!(imf_fixdate(text), moment, "{text}");
            assert_eq!(http_date(text, DECEMBER), moment, "{text}");
        }
    }

    /// Partition: the one form a sender must write is read, the space
    /// around it aside, and the two obsolete forms a recipient of
    /// [`http_date`] reads are not (decision 0147); the oracle is RFC 9110's
    /// own example, in each of its three forms.
    #[test]
    fn an_imf_fixdate_is_read_and_no_obsolete_form() {
        assert_eq!(
            imf_fixdate(" Sun, 06 Nov 1994 08:49:37 GMT\r"),
            Some(784_111_777)
        );
        for obsolete in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 +0000",
            "",
        ] {
            assert_eq!(imf_fixdate(obsolete), None, "{obsolete:?}");
        }
        // A day of the week that is not the date's is no date a sender
        // writes, while the recipient of any form reads past it.
        assert_eq!(imf_fixdate("Mon, 06 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(
            http_date("Mon, 06 Nov 1994 08:49:37 GMT", 0),
            Some(784_111_777)
        );
        assert_eq!(
            imf_fixdate("Fri, 31 Dec 9999 23:59:59 GMT"),
            Some(253_402_300_799)
        );
    }

    /// Boundary: the epoch, RFC 9110 section 5.6.7's own example, a leap
    /// day, and the last moment jiff holds and the first past it; the
    /// oracle is that section's example and the moments counted above.
    #[test]
    fn a_moment_is_written_as_the_imf_fixdate_a_sender_writes() {
        for (moment, written) in [
            (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (784_111_777, "Sun, 06 Nov 1994 08:49:37 GMT"),
            (1_961_668_800, "Sun, 29 Feb 2032 12:00:00 GMT"),
            (253_402_207_200, "Thu, 30 Dec 9999 22:00:00 GMT"),
        ] {
            assert_eq!(
                imf_fixdate_written(moment).as_deref(),
                Some(written),
                "{moment}"
            );
        }
        for past in [253_402_207_201, 253_402_300_799, u64::MAX] {
            assert_eq!(imf_fixdate_written(past), None, "{past}");
        }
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
            prop_assert_eq!(year_of(moment), year);
            // Two digits of the year: read for the century of `now`, a
            // little before the moment.
            let rfc_850 = format!(
                "{}, {day:02}-{month}-{:02} {clock} GMT",
                LONG_DAYS[weekday],
                year % 100
            );
            prop_assert_eq!(retry_after(&rfc_850, now), Some(moment - now), "{}", rfc_850);
        }

        /// Every moment jiff holds is written in the 29 characters of an
        /// IMF-fixdate and read back as itself, by the reader of that form
        /// and by the reader of every form: the writer and the readers are
        /// each other's oracle.
        #[test]
        fn a_written_date_is_read_back_as_its_moment(moment in 0_u64..=253_402_207_200) {
            let written = imf_fixdate_written(moment);
            prop_assert_eq!(written.as_ref().map(String::len), Some(29));
            let written = written.unwrap_or_default();
            prop_assert_eq!(imf_fixdate(&written), Some(moment), "{}", written);
            prop_assert_eq!(http_date(&written, moment), Some(moment), "{}", written);
        }

        /// Whatever a server sends and whenever, it is read or not, never
        /// past 9999, and seconds are what they say.
        #[test]
        fn anything_is_read_or_not(
            text in "[0-9]{1,6}|[ -~]{0,40}",
            now in any::<u64>(),
        ) {
            if let Some(seconds) = retry_after(&text, now) {
                // What reads as a number is seconds, and nothing else does;
                // anything else read is a date, which random text seldom is:
                // the dates' own cases are the tests above.
                let bound = 253_402_300_800_u64.saturating_sub(now);
                let said = text.trim().parse::<u64>();
                prop_assert!(
                    said.map_or(seconds <= bound, |said| said == seconds),
                    "{:?} at {}: {}", text, now, seconds
                );
            }
        }
    }
}
