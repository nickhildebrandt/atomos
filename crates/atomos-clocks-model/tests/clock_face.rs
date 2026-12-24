// SPDX-License-Identifier: GPL-3.0-or-later

//! A time as a clock writes it, row by row against what upstream's
//! `WallClock.format_time` (`src/utils.vala:174-193`) writes in the C
//! locale (the rows in `tests/fixtures/clock_face/rows.tsv`, each with its
//! upstream line), in a locale whose periods hold spaces and colons, and
//! for every time of the day. Upstream has no tests; these are the port's.

mod common;

use atomos_clocks_model::clock_face::{Format, Period, twelve_hour, twenty_four_hour, written};
use atomos_clocks_model::locale::Words;
use jiff::civil::Time;
use proptest::prelude::*;

use common::fixtures::{number, rows};

/// The rows of upstream's formats.
const CLOCK_FACE_ROWS: &str = include_str!("fixtures/clock_face/rows.tsv");

/// strftime's text with upstream's replacements made.
fn replaced(text: &str, format: Format) -> String {
    let text = text.replace(':', "\u{200e}\u{2236}");
    match format {
        Format::TwentyFour => text,
        Format::Twelve => text.replace(' ', "\u{2009}"),
    }
}

#[test]
fn every_row_is_written_as_upstream_writes_it() {
    let words = Words::english();
    let rows = rows(CLOCK_FACE_ROWS, 7);
    assert_eq!(rows.len(), 14);
    for (line, row) in rows {
        let time = Time::new(
            number(line, row[1]),
            number(line, row[2]),
            number(line, row[3]),
            0,
        )
        .unwrap_or_else(|error| panic!("line {line}: {}", atomos_error::said(&error)));
        let format = if row[4] == "12" {
            Format::Twelve
        } else {
            Format::TwentyFour
        };
        assert_eq!(
            written(time, format, row[5] == "yes", &words),
            replaced(row[6], format),
            "line {line} (utils.vala:{})",
            row[0]
        );
    }
}

#[test]
fn every_space_and_colon_of_a_period_is_replaced_as_upstream_replaces_it() {
    let mut words = Words::english();
    words.am = "a. m.".to_owned();
    words.pm = "p:m".to_owned();
    assert_eq!(
        written(jiff::civil::time(9, 0, 0, 0), Format::Twelve, false, &words),
        "09\u{200e}\u{2236}00\u{2009}a.\u{2009}m."
    );
    assert_eq!(
        written(
            jiff::civil::time(21, 0, 0, 0),
            Format::Twelve,
            false,
            &words
        ),
        "09\u{200e}\u{2236}00\u{2009}p\u{200e}\u{2236}m"
    );
    assert_eq!(
        written(
            jiff::civil::time(21, 0, 0, 0),
            Format::TwentyFour,
            false,
            &words
        ),
        "21\u{200e}\u{2236}00",
        "the 24-hour format names no period"
    );
}

#[test]
fn the_alarm_dialog_s_hours_go_to_twelve_and_back() {
    // alarm-setup-dialog.vala:218-229 and :268-280.
    assert_eq!(twelve_hour(0), (12, Period::Am));
    assert_eq!(twelve_hour(12), (12, Period::Pm));
    assert_eq!(twenty_four_hour(12, Period::Am), 0);
    assert_eq!(twenty_four_hour(12, Period::Pm), 12);
    assert_eq!(twenty_four_hour(7, Period::Pm), 19);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_time_has_its_digits_its_separators_and_its_period(
        hour in 0..24_i8,
        minute in 0..60_i8,
        second in 0..60_i8,
        seconds: bool,
    ) {
        let words = Words::english();
        let time = jiff::civil::time(hour, minute, second, 0);
        let digits = if seconds { 6 } else { 4 };
        let separators = if seconds { 2 } else { 1 };
        let twenty_four = written(time, Format::TwentyFour, seconds, &words);
        prop_assert_eq!(twenty_four.chars().count(), digits + 2 * separators);
        let twelve = written(time, Format::Twelve, seconds, &words);
        let period = if hour < 12 { "\u{2009}AM" } else { "\u{2009}PM" };
        prop_assert!(twelve.ends_with(period));
        let (shown, period) = twelve_hour(u8::try_from(hour).unwrap_or_default());
        prop_assert!((1..=12).contains(&shown));
        prop_assert_eq!(i8::try_from(twenty_four_hour(shown, period)).ok(), Some(hour));
    }

    #[test]
    fn no_hour_makes_a_clock_hour_beyond_the_day(hour: u8, pm: bool) {
        let period = if pm { Period::Pm } else { Period::Am };
        prop_assert!(twenty_four_hour(hour, period) < 24);
        prop_assert!((1..=12).contains(&twelve_hour(hour).0));
    }
}
