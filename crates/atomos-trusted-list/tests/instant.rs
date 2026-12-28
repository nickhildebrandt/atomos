// SPDX-License-Identifier: Apache-2.0

//! An instant read from XML Schema's `dateTime` as the lists write it, and
//! written as RFC 3339 in UTC.

use atomos_trusted_list::instant::{Instant, Malformed};
use proptest::prelude::*;

/// The seconds of a day.
const DAY: i64 = 86_400;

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

/// The year, the month and the day `instant` writes at midnight, read from
/// its text apart from the writer: `YYYY-MM-DDT00:00:00Z`, the year of any
/// width and sign.
fn date(instant: Instant) -> (i64, u8, u8) {
    let text = instant.to_string();
    let parsed = text.strip_suffix("T00:00:00Z").and_then(|date| {
        let mut fields = date.rsplitn(3, '-');
        let day = fields.next()?.parse().ok()?;
        let month = fields.next()?.parse().ok()?;
        Some((fields.next()?.parse().ok()?, month, day))
    });
    parsed.unwrap_or_else(|| panic!("{text} is no date at midnight"))
}

/// Verifies: REQ-SIGN-155. Technique: equivalence partitioning and
/// boundary values of the forms an instant is written in. Oracle: the
/// seconds since the epoch of each, as `date -u -d <text> +%s` gives them.
#[test]
fn an_instant_is_read_in_utc_from_each_form_the_lists_write() {
    for (text, seconds) in [
        ("1970-01-01T00:00:00Z", 0),
        ("2016-06-30T22:00:00Z", 1_467_324_000),
        ("2016-07-01T00:00:00+02:00", 1_467_324_000),
        ("2016-06-30T21:30:00-00:30", 1_467_324_000),
        ("2016-06-30T22:00:00.123Z", 1_467_324_000),
        ("2024-02-29T23:59:59Z", 1_709_251_199),
        ("2000-02-29T00:00:00Z", 951_782_400),
        ("1969-12-31T23:59:59Z", -1),
        ("2099-12-31T23:59:59+14:00", 4_102_394_399),
        ("0000-01-01T00:00:00Z", -62_167_219_200),
        ("0000-01-01T01:00:00+01:00", -62_167_219_200),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ] {
        assert_eq!(Instant::parsed(text), Ok(Instant(seconds)), "{text}");
    }
}

/// Verifies: REQ-SIGN-155. Technique: equivalence partitioning of what is
/// no instant. Oracle: XML Schema's `dateTime` and the calendar -- each
/// refused, its text said.
#[test]
fn what_is_no_instant_is_refused() {
    for text in [
        "",
        "2016-06-30",
        "2016-06-30T22:00:00",
        "2016-06-30 22:00:00Z",
        "2016/06/30T22:00:00Z",
        "2016-13-01T00:00:00Z",
        "2016-00-01T00:00:00Z",
        "2016-04-31T00:00:00Z",
        "2016-06-00T00:00:00Z",
        "2023-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2016-06-30T24:00:00Z",
        "2016-06-30T22:60:00Z",
        "2016-06-30T22:00:60Z",
        "2016-06-30T22:00:00.Z",
        "2016-06-30T22:00:00+15:00",
        "2016-06-30T22:00:00+14:01",
        "0000-01-01T00:00:00+01:00",
        "9999-12-31T23:59:59-00:01",
        "2016-06-30T22:00:00+02:60",
        "2016-06-30T22:00:00+0200",
        "2016-06-30T22:00:00z",
        "2016-06-30T22:00:\u{e4}0Z",
    ] {
        let refused = Instant::parsed(text).expect_err(text);
        assert_eq!(refused, Malformed(text.chars().take(40).collect()));
        assert!(
            atomos_error::said(&refused).contains("no instant"),
            "{text}"
        );
    }
}

/// Verifies: M3.336. Technique: boundary values of the calendar's leap
/// rule and of the years an instant writes -- 1970, leap days of a year
/// divisible by 4, by 100 (none) and by 400, and the first and the last of
/// the four-digit years. Oracle: each date's days counted apart from jiff,
/// by Python's `datetime`.
#[test]
fn each_date_the_callers_meet_is_its_day_and_back() {
    for (text, days) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1969-12-31T00:00:00Z", -1),
        ("1972-02-29T00:00:00Z", 789),
        ("2000-02-29T00:00:00Z", 11_016),
        ("2000-03-01T00:00:00Z", 11_017),
        ("1900-02-28T00:00:00Z", -25_509),
        ("1900-03-01T00:00:00Z", -25_508),
        ("2024-02-29T00:00:00Z", 19_782),
        ("2100-02-28T00:00:00Z", 47_540),
        ("2100-03-01T00:00:00Z", 47_541),
        ("9999-12-31T00:00:00Z", 2_932_896),
        ("0000-01-01T00:00:00Z", -719_528),
    ] {
        let instant = Instant(days * DAY);
        assert_eq!(Instant::parsed(text), Ok(instant), "{text}");
        assert_eq!(instant.to_string(), text, "{days}");
    }
}

/// Verifies: M3.336. Technique: boundary values of the count -- the first
/// and the last instant an `i64` of seconds holds, far past the years jiff's
/// calendar has. Oracle: the two ends' dates as Howard Hinnant's day count
/// gives their days (chrono's `DateTime` the same), and their times of day
/// by the seconds' remainder.
#[test]
fn the_ends_of_a_count_are_dates() {
    assert_eq!(
        Instant(i64::MAX).to_string(),
        "292277026596-12-04T15:30:07Z"
    );
    assert_eq!(
        Instant(i64::MIN).to_string(),
        "-292277022657-01-27T08:29:52Z"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIGN-156. Technique: property-based testing over
    /// every instant of a year of four digits, the bounds included.
    /// Oracle: the round trip -- an instant written reads back as itself.
    #[test]
    fn an_instant_written_reads_back_as_itself(seconds in -62_167_219_200_i64..=253_402_300_799) {
        let instant = Instant(seconds);
        prop_assert_eq!(Instant::parsed(&instant.to_string()), Ok(instant));
    }

    /// Verifies: M3.336. Technique: property-based testing over every day
    /// an `i64` of seconds counts, far past the years jiff's calendar has.
    /// Oracle: the calendar's rule -- a month 1 to 12, a day of it, and the
    /// next day's date the day after this one's.
    #[test]
    fn every_day_of_a_count_of_seconds_is_a_date(days in (i64::MIN / DAY)..(i64::MAX / DAY)) {
        let (year, month, day) = date(Instant(days * DAY));
        prop_assert!((1..=12).contains(&month));
        prop_assert!((1..=days_in(year, month)).contains(&day));
        let next = if day < days_in(year, month) {
            (year, month, day + 1)
        } else if month < 12 {
            (year, month + 1, 1)
        } else {
            (year + 1, 1, 1)
        };
        prop_assert_eq!(date(Instant((days + 1) * DAY)), next);
    }

    /// Verifies: REQ-SIGN-155. Technique: property-based testing over any
    /// text. Oracle: the reader's contract -- an instant, which writes
    /// back as one that reads as itself, or a refusal that says the text.
    #[test]
    fn any_text_is_an_instant_or_refused(text in "\\PC{0,30}") {
        match Instant::parsed(&text) {
            Ok(instant) => prop_assert_eq!(Instant::parsed(&instant.to_string()), Ok(instant)),
            Err(refused) => prop_assert_eq!(refused, Malformed(text.chars().take(40).collect())),
        }
    }
}
