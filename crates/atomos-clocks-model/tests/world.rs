// SPDX-License-Identifier: GPL-3.0-or-later

//! What a world clock shows, over places of the table and real zones: the
//! time there, the day against the local one across the date line and the
//! turn of the year (upstream's `day_label`, `src/world-item.vala:169-186`,
//! guessed it from the day of the year), the offset in words and the light.

mod common;

use atomos_clocks_model::world::{day_label, offset, read};
use atomos_gettext::English;
use atomos_places::Table;
use atomos_places::sun::SunState;
use jiff::civil::{date, time};
use proptest::prelude::*;

use common::moments::{instant, zone};

/// A reading of a place of the table, by its identifier, against a local
/// zone at an instant.
fn reading(identifier: &str, local: &str, at: &str) -> atomos_clocks_model::world::Reading {
    let table = Table::embedded()
        .unwrap_or_else(|error| panic!("the table reads: {}", atomos_error::said(&error)));
    let place = table
        .find(identifier)
        .unwrap_or_else(|| panic!("{identifier} is a place"));
    let there = place
        .time_zone()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    read(place, &there, &zone(local), instant(at), &English)
}

#[test]
fn a_clock_across_the_date_line_is_a_day_ahead() {
    let auckland = reading("NZ/Auckland", "Europe/Berlin", "2026-12-31T18:00:00Z");
    assert_eq!(auckland.time, time(7, 0, 0, 0));
    assert_eq!(
        auckland.day.map(|text| text.to_string()).as_deref(),
        Some("Tomorrow"),
        "the first of January there, the last of December here"
    );
    assert_eq!(auckland.difference.to_string(), "12\u{a0}h ahead");
    assert_eq!(auckland.sun, SunState::Day);
}

#[test]
fn a_clock_west_of_here_may_be_a_day_behind() {
    let honolulu = reading(
        "US/Hawaii/Honolulu",
        "Europe/Berlin",
        "2027-01-01T05:00:00Z",
    );
    assert_eq!(honolulu.time, time(19, 0, 0, 0));
    assert_eq!(
        honolulu.day.map(|text| text.to_string()).as_deref(),
        Some("Yesterday")
    );
    assert_eq!(honolulu.difference.to_string(), "11\u{a0}h behind");
}

#[test]
fn a_named_zone_has_no_sun() {
    let utc = reading("@UTC", "UTC", "2026-06-21T12:00:00Z");
    assert_eq!(utc.sun, SunState::None);
    assert_eq!(utc.difference.to_string(), "Current timezone");
    assert_eq!(utc.day, None);
}

#[test]
fn days_two_apart_are_tomorrow_and_yesterday_as_upstream_said() {
    assert_eq!(
        day_label(date(2026, 12, 30), date(2027, 1, 1))
            .map(|text| text.to_string())
            .as_deref(),
        Some("Tomorrow")
    );
    assert_eq!(
        offset(
            &zone("Etc/GMT+12"),
            &zone("Pacific/Kiritimati"),
            instant("2026-06-01T11:30:00Z")
        ),
        -26 * 3600
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_day_follows_the_offset(second in 1_767_225_600_i64..1_830_297_600) {
        let at = jiff::Timestamp::from_second(second).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        let here = zone("Europe/Berlin");
        let there = zone("Pacific/Auckland");
        let label = day_label(
            at.to_zoned_datetime(here.clone()).date(),
            at.to_zoned_datetime(there.clone()).date(),
        );
        prop_assert!(offset(&here, &there, at) < 0, "Auckland is ahead");
        prop_assert!(label.is_none_or(|text| text.to_string() == "Tomorrow"));
    }
}
