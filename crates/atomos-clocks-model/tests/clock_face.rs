// SPDX-License-Identifier: GPL-3.0-or-later

//! A time as a clock writes it, row by row against gnome-desktop's formats
//! of the top bar (`gnome-wall-clock.c`) as strftime writes them in the C
//! locale with the hour of 12 unpadded (the rows in
//! `tests/fixtures/clock_face/rows.tsv`, each with its format): the Clocks
//! write the time of day by the desktop's one formatter, as the top bar does
//! (architecture review r31, R31-10); in a locale whose periods hold spaces
//! and colons; and for every time of the day.

mod common;

use atomos_clocks_model::clock_face::{Format, Period, twelve_hour, twenty_four_hour, written};
use atomos_clocks_model::locale::Words;
use atomos_gettext::{English, Message, Translation};
use jiff::civil::Time;
use proptest::prelude::*;

use common::fixtures::{number, rows};

/// The rows of gnome-desktop's formats.
const CLOCK_FACE_ROWS: &str = include_str!("fixtures/clock_face/rows.tsv");

/// A locale whose periods hold a space, a full stop and a colon.
struct Spaced;

impl Translation for Spaced {
    fn text(&self, message: &Message) -> String {
        match (message.context, message.identifier) {
            (Some("GDateTime"), "AM") => "a. m.".to_owned(),
            (Some("GDateTime"), "PM") => "p:m".to_owned(),
            (_, identifier) => identifier.to_owned(),
        }
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        message.english(Some(count)).to_owned()
    }
}

#[test]
fn every_row_is_written_as_the_top_bar_writes_it() {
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
            written(time, format, row[5] == "yes", &English, &words),
            row[6].replace(':', "\u{2236}"),
            "line {line} ({})",
            row[0]
        );
    }
}

/// R31-10: a time of the Clocks' face, on either clock the person chose,
/// is the text the top bar's formatter writes -- the r31 case, 13:01, "1:01
/// PM" on the 12-hour clock, among them.
#[test]
fn the_face_writes_every_minute_as_the_top_bar_does_on_either_clock() {
    let words = Words::english();
    assert_eq!(
        written(
            jiff::civil::time(13, 1, 0, 0),
            Format::Twelve,
            false,
            &English,
            &words
        ),
        "1\u{2236}01 PM"
    );
    for hour in 0..24 {
        for minute in [0, 1, 59] {
            let time = jiff::civil::time(hour, minute, 0, 0);
            for (format, twelve_hours) in [(Format::Twelve, true), (Format::TwentyFour, false)] {
                let bar = atomos_time_notation::clock::written(
                    atomos_time_notation::clock::Format::time_of_day(twelve_hours),
                    jiff::civil::DateTime::from_parts(jiff::civil::Date::ZERO, time),
                    &English,
                    &words.calendar,
                );
                assert_eq!(
                    written(time, format, false, &English, &words),
                    bar,
                    "{time} {format:?}"
                );
            }
        }
    }
}

#[test]
fn a_period_s_words_are_written_as_the_locale_says_them() {
    let words = Words {
        calendar: atomos_time_notation::Words::of(&Spaced),
        ..Words::english()
    };
    let at = |hour| jiff::civil::time(hour, 0, 0, 0);
    assert_eq!(
        written(at(9), Format::Twelve, false, &Spaced, &words),
        "9\u{2236}00 a. m."
    );
    assert_eq!(
        written(at(21), Format::Twelve, false, &Spaced, &words),
        "9\u{2236}00 p:m"
    );
    assert_eq!(
        written(at(21), Format::TwentyFour, false, &Spaced, &words),
        "21\u{2236}00",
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
        let twenty_four = written(time, Format::TwentyFour, seconds, &English, &words);
        prop_assert_eq!(twenty_four.chars().count(), digits + separators);
        let twelve = written(time, Format::Twelve, seconds, &English, &words);
        let period = if hour < 12 { " AM" } else { " PM" };
        prop_assert!(twelve.ends_with(period));
        // The hour of 12 is unpadded: one digit below ten.
        let hour_digits = twelve.chars().take_while(char::is_ascii_digit).count();
        let twelve_hour_of = if hour % 12 == 0 { 12 } else { hour % 12 };
        prop_assert_eq!(hour_digits, if twelve_hour_of < 10 { 1 } else { 2 });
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
