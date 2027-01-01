// SPDX-License-Identifier: GPL-3.0-or-later

//! A place's offset from the local clock in words: upstream's sentence of
//! `get_time_difference_message` (`src/utils.vala:54-83`) with the
//! difference as a span by the desktop's one writer of spans (roadmap
//! M22.352), between real zones of the system's tz database across their
//! changes of daylight saving time: whole hours, the half hour of Lord Howe
//! Island, the quarters of Kathmandu and the Chatham Islands.

mod common;

use atomos_clocks_model::difference::time_difference;
use atomos_clocks_model::world::offset;
use atomos_gettext::English;
use proptest::prelude::*;

use common::moments::{instant, zone};

#[test]
fn every_offset_is_said_as_a_span_ahead_or_behind() {
    let cases = [
        (0, "Current timezone"),
        (3_600, "1\u{a0}h behind"),
        (18_000, "5\u{a0}h behind"),
        (1_800, "30\u{a0}min behind"),
        (5_400, "1\u{a0}h 30\u{a0}min behind"),
        (-3_600, "1\u{a0}h ahead"),
        (-37_800, "10\u{a0}h 30\u{a0}min ahead"),
        (-4_800, "1\u{a0}h 20\u{a0}min ahead"),
        (-900, "15\u{a0}min ahead"),
        (-93_600, "26\u{a0}h ahead"),
    ];
    for (seconds, expected) in cases {
        assert_eq!(
            time_difference(seconds, &English).to_string(),
            expected,
            "{seconds} s"
        );
    }
}

/// What a clock of `there` shows against a local clock of `here` at an
/// instant.
fn said(here: &str, there: &str, at: &str) -> String {
    time_difference(offset(&zone(here), &zone(there), instant(at)), &English).to_string()
}

#[test]
fn zones_differ_by_their_offsets_at_the_instant() {
    assert_eq!(
        said("Europe/Berlin", "America/New_York", "2026-01-15T12:00:00Z"),
        "6\u{a0}h behind"
    );
    assert_eq!(
        said("Europe/Berlin", "America/New_York", "2026-03-20T12:00:00Z"),
        "5\u{a0}h behind",
        "New York has changed to summer time, Berlin not yet"
    );
    assert_eq!(
        said("Europe/Berlin", "America/New_York", "2026-10-30T12:00:00Z"),
        "5\u{a0}h behind",
        "Berlin has changed back, New York not yet"
    );
    assert_eq!(
        said("America/New_York", "Europe/Berlin", "2026-07-01T12:00:00Z"),
        "6\u{a0}h ahead"
    );
    assert_eq!(
        said("Europe/Berlin", "Europe/Paris", "2026-07-01T12:00:00Z"),
        "Current timezone"
    );
}

#[test]
fn half_and_quarter_hours_are_said_in_minutes() {
    assert_eq!(
        said("UTC", "Australia/Lord_Howe", "2026-07-01T00:00:00Z"),
        "10\u{a0}h 30\u{a0}min ahead",
        "Lord Howe's standard time is ten and a half hours ahead"
    );
    assert_eq!(
        said("UTC", "Australia/Lord_Howe", "2026-12-01T00:00:00Z"),
        "11\u{a0}h ahead",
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
        "30\u{a0}min ahead"
    );
    assert_eq!(
        said("UTC", "Asia/Kathmandu", "2026-07-01T00:00:00Z"),
        "5\u{a0}h 45\u{a0}min ahead"
    );
    assert_eq!(
        said("UTC", "Pacific/Chatham", "2026-07-01T00:00:00Z"),
        "12\u{a0}h 45\u{a0}min ahead"
    );
    assert_eq!(
        said("UTC", "Pacific/Chatham", "2026-12-01T00:00:00Z"),
        "13\u{a0}h 45\u{a0}min ahead"
    );
    assert_eq!(
        said("Pacific/Chatham", "Asia/Kathmandu", "2026-07-01T00:00:00Z"),
        "7\u{a0}h behind"
    );
    assert_eq!(
        said(
            "Pacific/Kiritimati",
            "Pacific/Pago_Pago",
            "2026-07-01T00:00:00Z"
        ),
        "25\u{a0}h behind",
        "across the date line"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_offset_is_said_and_its_sign_chooses_the_message(seconds in -200_000_i64..200_000) {
        let said = time_difference(seconds, &English).to_string();
        prop_assert!(!said.is_empty());
        prop_assert_eq!(said.ends_with("behind"), seconds > 0);
        prop_assert_eq!(said.ends_with("ahead"), seconds < 0);
    }

    #[test]
    fn no_offset_panics(seconds: i64) {
        let _ = time_difference(seconds, &English);
    }
}
