// SPDX-License-Identifier: GPL-3.0-or-later

//! The sun, against the U.S. Naval Observatory's published sunrise and
//! sunset (`tests/fixtures/sun/usno.tsv`, each row with the address of the
//! table it was read from): within two minutes at every place, from the
//! equator to the polar circles and across the date line, and neither on a
//! polar day or night. Upstream's `twilight.c` and libgweather's `sun.c`
//! have no tests of their own; the Clocks' porting specification's F1 to
//! F3 say what the port fixes.

use atomos_places::Coordinates;
use atomos_places::sun::{HORIZON, SunState, day, elevation, state};
use atomos_testkit::floats;
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::{Offset, TimeZone};
use proptest::prelude::*;

/// The Naval Observatory's rows.
const USNO_ROWS: &str = include_str!("fixtures/sun/usno.tsv");

/// How far from the Naval Observatory's minute a time may be: its own
/// rounding to the minute, and a minute of the algorithm's.
const TOLERANCE_SECONDS: i64 = 120;

/// Each row of a fixture with its line, from 1, its lines starting with `#`
/// comments; every row has `fields` fields, or the test fails naming the
/// line.
fn rows(text: &'static str, fields: usize) -> Vec<(usize, Vec<&'static str>)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#'))
        .map(|(index, line)| {
            let row: Vec<&str> = line.split('\t').collect();
            assert_eq!(
                row.len(),
                fields,
                "line {} has {fields} fields: {line}",
                index + 1
            );
            (index + 1, row)
        })
        .collect()
}

/// A field read as a number, or the test fails naming the line.
fn number<T: std::str::FromStr>(line: usize, field: &str) -> T {
    field
        .parse()
        .unwrap_or_else(|_| panic!("line {line}: {field:?} is a number"))
}

/// An instant from its RFC 3339 text.
fn instant(text: &str) -> Timestamp {
    text.parse()
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// An instant from a local date, a `HH:MM` time and an offset.
fn at(date: Date, clock: &str, zone: &TimeZone) -> Timestamp {
    let datetime = date.to_datetime(
        clock
            .parse()
            .unwrap_or_else(|error| panic!("{clock}: {}", atomos_error::said(&error))),
    );
    zone.to_timestamp(datetime)
        .unwrap_or_else(|error| panic!("{clock}: {}", atomos_error::said(&error)))
}

#[test]
fn every_rise_and_set_is_the_naval_observatory_s_within_two_minutes() {
    let rows = rows(USNO_ROWS, 7);
    assert_eq!(rows.len(), 20);
    for (line, row) in rows {
        let date: Date = number(line, row[0]);
        let place = Coordinates {
            latitude: number(line, row[1]),
            longitude: number(line, row[2]),
        };
        let hours: f64 = number(line, row[3]);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an offset of the fixture is whole quarter hours"
        )]
        let seconds = (hours * 3600.0).round() as i32;
        let offset = Offset::from_seconds(seconds)
            .unwrap_or_else(|error| panic!("line {line}: {}", atomos_error::said(&error)));
        let zone = TimeZone::fixed(offset);
        let found = day(date, &zone, place);
        for (expected, computed, what) in [(row[4], found.rise, "rise"), (row[5], found.set, "set")]
        {
            match (expected, computed) {
                ("-", None) => {}
                ("-", Some(computed)) => panic!(
                    "line {line}: a {what} at {computed}, none published ({})",
                    row[6]
                ),
                (_, None) => panic!("line {line}: no {what}, {expected} published ({})", row[6]),
                (_, Some(computed)) => {
                    let published = at(date, expected, &zone);
                    let apart = (computed.as_second() - published.as_second()).abs();
                    assert!(
                        apart <= TOLERANCE_SECONDS,
                        "line {line}: the {what} at {computed}, {apart} s from {published} ({})",
                        row[6]
                    );
                }
            }
        }
    }
}

#[test]
fn twilight_follows_the_sun_through_an_evening() {
    // Greenwich, 2026-12-21: sunset 15:53, civil twilight ending 16:33
    // (the Naval Observatory's row).
    let greenwich = Some(Coordinates {
        latitude: 51.48,
        longitude: 0.0,
    });
    let at = |text| state(instant(text), greenwich);
    assert_eq!(at("2026-12-21T15:50:00Z"), SunState::Day);
    assert_eq!(at("2026-12-21T15:58:00Z"), SunState::Civil);
    assert_eq!(at("2026-12-21T16:30:00Z"), SunState::Civil);
    assert_eq!(at("2026-12-21T16:37:00Z"), SunState::Nautical);
    assert_eq!(at("2026-12-21T23:00:00Z"), SunState::Night);
    assert_eq!(state(instant("2026-12-21T12:00:00Z"), None), SunState::None);
}

#[test]
fn the_polar_night_still_has_its_twilight() {
    // Tromso, 2026-12-21: no sunrise, civil twilight from 09:31 to 13:53 at
    // UTC+1 (the Naval Observatory's row); F1: upstream's polar test
    // misjudged the season.
    let tromso = Some(Coordinates {
        latitude: 69.65,
        longitude: 18.96,
    });
    assert_eq!(
        state(instant("2026-12-21T10:42:00Z"), tromso),
        SunState::Civil
    );
    assert_eq!(
        state(instant("2026-12-21T22:00:00Z"), tromso),
        SunState::Night
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn at_a_computed_rise_or_set_the_sun_is_on_the_horizon(
        latitude in floats::within(-65.0_f64..65.0),
        longitude in floats::within(-180.0_f64..180.0),
        day_of_year in 0_i64..366,
    ) {
        let place = Coordinates { latitude, longitude };
        let date = jiff::civil::date(2026, 1, 1)
            .checked_add(jiff::SignedDuration::from_hours(24 * day_of_year))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let found = day(date, &TimeZone::UTC, place);
        for moment in [found.rise, found.set].into_iter().flatten() {
            let height = elevation(moment, place);
            prop_assert!((height - HORIZON).abs() < 0.05, "{} at {}", height, moment);
        }
    }

    #[test]
    fn no_place_or_instant_panics(
        latitude: f64,
        longitude: f64,
        second in Timestamp::MIN.as_second()..Timestamp::MAX.as_second(),
    ) {
        let moment = Timestamp::from_second(second).unwrap_or(Timestamp::UNIX_EPOCH);
        let place = Coordinates { latitude, longitude };
        let _ = state(moment, Some(place));
        let height = elevation(moment, place);
        prop_assert!(height.is_nan() || (-90.0..=90.0).contains(&height));
    }
}
