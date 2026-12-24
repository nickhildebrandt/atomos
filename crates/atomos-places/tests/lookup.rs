// SPDX-License-Identifier: GPL-3.0-or-later

//! The places of the table compiled in found by a position and by a zone:
//! the city nearest a position, as GNOME Weather's current location asked
//! libgweather's `find_nearest_city`, and the city a zone of the tz
//! database stands for (decision 0206). The nearest city is held to the
//! angle between unit vectors, a reckoning of the great circle apart from
//! the haversine the crate compares.

mod common;

use atomos_places::{Coordinates, Kind, Place};
use atomos_testkit::floats;
use proptest::prelude::*;

use common::embedded::table;

/// A position.
fn position(latitude: f64, longitude: f64) -> Coordinates {
    Coordinates {
        latitude,
        longitude,
    }
}

/// The identifier of the city nearest a position.
fn nearest(latitude: f64, longitude: f64) -> Option<&'static str> {
    table()
        .nearest(position(latitude, longitude))
        .map(|place| place.identifier)
}

/// The cosine of the angle at the Earth's centre between two places, from
/// their unit vectors: the larger, the nearer.
fn closeness(from: Coordinates, to: Coordinates) -> f64 {
    let vector = |place: Coordinates| {
        let (latitude, longitude) = (place.latitude.to_radians(), place.longitude.to_radians());
        [
            latitude.cos() * longitude.cos(),
            latitude.cos() * longitude.sin(),
            latitude.sin(),
        ]
    };
    let (from, to) = (vector(from), vector(to));
    from[0] * to[0] + from[1] * to[1] + from[2] * to[2]
}

/// The table's cities with their coordinates.
fn cities() -> Vec<(&'static Place, Coordinates)> {
    table()
        .places()
        .iter()
        .filter(|place| place.kind == Kind::City)
        .filter_map(|place| place.coordinates.map(|coordinates| (place, coordinates)))
        .collect()
}

#[test]
fn a_city_s_own_position_finds_it() {
    assert_eq!(nearest(52.516_667, 13.383_333), Some("DE/Berlin/Berlin"));
    assert_eq!(
        nearest(40.714_269, -74.005_973),
        Some("US/New York/New York")
    );
}

#[test]
fn a_position_between_cities_finds_the_nearest() {
    // The Brandenburg Gate is in Berlin; the South Pole, far from every
    // city, is still nearest one.
    assert_eq!(nearest(52.5163, 13.3777), Some("DE/Berlin/Berlin"));
    let pole = table().nearest(position(-90.0, 0.0));
    assert!(pole.is_some_and(|place| place.kind == Kind::City));
    assert_eq!(nearest(f64::NAN, 0.0), None);
}

#[test]
fn a_zone_stands_for_the_city_it_is_named_for() {
    let of_zone = |zone: &str| table().of_zone(zone).map(|place| place.identifier);
    assert_eq!(of_zone("Europe/Berlin"), Some("DE/Berlin/Berlin"));
    assert_eq!(of_zone("America/New_York"), Some("US/New York/New York"));
    assert_eq!(of_zone("UTC"), None);
    assert_eq!(of_zone("Etc/GMT+12"), None);
    assert_eq!(of_zone("Nowhere/Atlantis"), None);
}

#[test]
fn every_zone_named_for_a_city_of_the_table_finds_that_city() {
    let mut found = 0;
    for place in table().places() {
        let Some(answer) = table().of_zone(place.zone) else {
            continue;
        };
        found += 1;
        assert_eq!(answer.zone, place.zone);
        assert_eq!(answer.kind, Kind::City);
        let last = place.zone.rsplit('/').next().unwrap_or_default();
        assert_eq!(answer.name.english, last.replace('_', " "));
    }
    assert!(found > 150, "{found} places in zones named for a city");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn no_city_is_nearer_than_the_one_found(
        latitude in floats::within(-90.0_f64..=90.0),
        longitude in floats::within(-180.0_f64..=180.0),
    ) {
        let here = position(latitude, longitude);
        let found = table().nearest(here);
        let Some(Some(coordinates)) = found.map(|place| place.coordinates) else {
            panic!("a city is nearest every position");
        };
        let best = closeness(here, coordinates);
        for (place, other) in cities() {
            prop_assert!(
                closeness(here, other) <= best + 1e-12,
                "{} is nearer {:?} than {:?}",
                place.identifier,
                here,
                found.map(|place| place.identifier)
            );
        }
    }
}
