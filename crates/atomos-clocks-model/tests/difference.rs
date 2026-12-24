// SPDX-License-Identifier: GPL-3.0-or-later

//! A place's offset from the local clock in words, row by row against
//! upstream's `get_time_difference_message` (`src/utils.vala:54-83`, the
//! rows in `tests/fixtures/difference/rows.tsv`), and between real zones
//! of the system's tz database across their changes of daylight saving
//! time: whole hours, the half hour of Lord Howe Island, the quarters of
//! Kathmandu and the Chatham Islands.

mod common;

use atomos_clocks_model::difference::time_difference;
use atomos_clocks_model::world::offset;
use proptest::prelude::*;

use common::fixtures::{number, rows};
use common::moments::{instant, zone};

/// The rows of upstream's messages.
const DIFFERENCE_ROWS: &str = include_str!("fixtures/difference/rows.tsv");

#[test]
fn every_row_is_said_as_upstream_says_it() {
    let rows = rows(DIFFERENCE_ROWS, 4);
    assert_eq!(rows.len(), 14);
    for (line, row) in rows {
        let radix = row[2].chars().next().unwrap_or('.');
        assert_eq!(
            time_difference(number(line, row[1]), radix).to_string(),
            row[3],
            "line {line} (utils.vala:{})",
            row[0]
        );
    }
}

/// What a clock of `there` shows against a local clock of `here` at an
/// instant.
fn said(here: &str, there: &str, at: &str) -> String {
    time_difference(offset(&zone(here), &zone(there), instant(at)), '.').to_string()
}

#[test]
fn zones_differ_by_their_offsets_at_the_instant() {
    assert_eq!(
        said("Europe/Berlin", "America/New_York", "2026-01-15T12:00:00Z"),
        "6 hours behind"
    );
    assert_eq!(
        said("Europe/Berlin", "America/New_York", "2026-03-20T12:00:00Z"),
        "5 hours behind",
        "New York has changed to summer time, Berlin not yet"
    );
    assert_eq!(
        said("Europe/Berlin", "America/New_York", "2026-10-30T12:00:00Z"),
        "5 hours behind",
        "Berlin has changed back, New York not yet"
    );
    assert_eq!(
        said("America/New_York", "Europe/Berlin", "2026-07-01T12:00:00Z"),
        "6 hours ahead"
    );
    assert_eq!(
        said("Europe/Berlin", "Europe/Paris", "2026-07-01T12:00:00Z"),
        "Current timezone"
    );
}

#[test]
fn half_and_quarter_hours_are_said_with_their_fraction() {
    assert_eq!(
        said("UTC", "Australia/Lord_Howe", "2026-07-01T00:00:00Z"),
        "10.5 hours ahead",
        "Lord Howe's standard time is ten and a half hours ahead"
    );
    assert_eq!(
        said("UTC", "Australia/Lord_Howe", "2026-12-01T00:00:00Z"),
        "11 hours ahead",
        "its summer time is half an hour more"
    );
    assert_eq!(
        said(
            "Australia/Sydney",
            "Australia/Lord_Howe",
            "2026-12-01T00:00:00Z"
        ),
        "Current timezone",
        "in summer Sydney is an hour on, Lord Howe half an hour"
    );
    assert_eq!(
        said(
            "Australia/Sydney",
            "Australia/Lord_Howe",
            "2026-07-01T00:00:00Z"
        ),
        "0.5 hours ahead"
    );
    assert_eq!(
        said("UTC", "Asia/Kathmandu", "2026-07-01T00:00:00Z"),
        "5.75 hours ahead"
    );
    assert_eq!(
        said("UTC", "Pacific/Chatham", "2026-07-01T00:00:00Z"),
        "12.75 hours ahead"
    );
    assert_eq!(
        said("UTC", "Pacific/Chatham", "2026-12-01T00:00:00Z"),
        "13.75 hours ahead"
    );
    assert_eq!(
        said("Pacific/Chatham", "Asia/Kathmandu", "2026-07-01T00:00:00Z"),
        "7 hours behind"
    );
    assert_eq!(
        said(
            "Pacific/Kiritimati",
            "Pacific/Pago_Pago",
            "2026-07-01T00:00:00Z"
        ),
        "25 hours behind",
        "across the date line"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_offset_is_said_and_its_sign_chooses_the_message(seconds in -200_000_i64..200_000) {
        let said = time_difference(seconds, '.').to_string();
        prop_assert!(!said.is_empty());
        prop_assert_eq!(said.ends_with("behind"), seconds > 0);
        prop_assert_eq!(said.ends_with("ahead"), seconds < 0);
    }

    #[test]
    fn no_offset_panics(seconds: i64, radix: char) {
        let _ = time_difference(seconds, radix);
    }
}
