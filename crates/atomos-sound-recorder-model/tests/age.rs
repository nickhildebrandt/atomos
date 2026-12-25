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

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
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
