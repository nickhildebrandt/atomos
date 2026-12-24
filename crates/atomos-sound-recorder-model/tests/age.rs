// SPDX-License-Identifier: GPL-3.0-or-later

//! The age of a recording, held to upstream's `displayDateTime` row by row
//! (`tests/fixtures/age/rows.tsv`), counted in calendar days (the port's
//! D5), its messages, and its order for any count of days.

use atomos_sound_recorder_model::age::{self, Age};
use proptest::prelude::*;

/// The rows of the table: the calendar days and the English text.
fn ages() -> Vec<(i64, String)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/age/rows.tsv");
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('\t');
            let days = fields
                .next()
                .and_then(|field| field.parse().ok())
                .unwrap_or_else(|| panic!("{line}: no days"));
            let said = fields.next().unwrap_or_else(|| panic!("{line}: no text"));
            (days, said.to_owned())
        })
        .collect()
}

#[test]
fn every_row_of_upstream_s_ages_is_said_so() {
    let rows = ages();
    assert_eq!(rows.len(), 17, "the table has its rows");
    for (days, said) in rows {
        let age = Age::of(days);
        if said == "TODAY" {
            assert_eq!(age, Age::Today, "{days} days");
            assert_eq!(
                age.text(),
                None,
                "the time of day, which the program writes"
            );
        } else {
            assert_eq!(
                age.text().map(|text| text.to_string()).as_deref(),
                Some(said.as_str()),
                "{days} days"
            );
        }
    }
}

#[test]
fn an_age_is_said_in_the_listed_messages() {
    let listed = age::messages();
    for age in [
        Age::Yesterday,
        Age::Days(3),
        Age::LastWeek,
        Age::Weeks(2),
        Age::LastMonth,
        Age::Months(5),
        Age::LastYear,
        Age::Years(4),
    ] {
        let text = age
            .text()
            .unwrap_or_else(|| panic!("{age:?} has no message"));
        assert!(listed.contains(&text.message), "{age:?} is said unlisted");
    }
    assert_eq!(
        Age::Days(1).text().map(|text| text.to_string()).as_deref(),
        Some("1 day ago")
    );
    assert_eq!(Age::Years(2).text().and_then(|text| text.count), Some(2));
}

#[test]
fn a_date_s_number_counts_the_days_from_1970() {
    for (date, number) in [
        ((1970, 1, 1), 0),
        ((1969, 12, 31), -1),
        ((2000, 2, 29), 11_016),
        ((2000, 3, 1), 11_017),
        ((1900, 3, 1), -25_508),
        ((2026, 12, 20), 20_807),
        ((1, 1, 1), -719_162),
    ] {
        let (year, month, day) = date;
        assert_eq!(age::day_number(year, month, day), number, "{date:?}");
    }
}

/// The days of `month` in `year`, by the Gregorian rule, for the test's
/// own walk through the calendar.
fn days_in(year: i32, month: u32) -> u32 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_next_date_is_the_next_number(
        year in -100_000_i32..100_000,
        month in 1_u32..=12,
        day in 1_u32..=31,
    ) {
        let day = day.min(days_in(year, month));
        let next = if day < days_in(year, month) {
            (year, month, day + 1)
        } else if month < 12 {
            (year, month + 1, 1)
        } else {
            (year + 1, 1, 1)
        };
        prop_assert_eq!(
            age::day_number(next.0, next.1, next.2),
            age::day_number(year, month, day) + 1
        );
    }

    #[test]
    fn an_older_recording_is_never_younger(earlier in any::<i64>(), later in any::<i64>()) {
        let (young, old) = if earlier <= later { (earlier, later) } else { (later, earlier) };
        prop_assert!(Age::of(young) <= Age::of(old));
    }

    #[test]
    fn a_count_is_never_below_its_bound(days in 2_i64..100_000) {
        match Age::of(days) {
            Age::Days(count) => prop_assert!((2..7).contains(&count)),
            Age::Weeks(count) => prop_assert!((2..4).contains(&count)),
            Age::Months(count) => prop_assert!((2..12).contains(&count)),
            Age::Years(count) => prop_assert!(count >= 2),
            Age::LastWeek | Age::LastMonth | Age::LastYear => {}
            other => prop_assert!(false, "{} days are {:?}", days, other),
        }
    }
}
