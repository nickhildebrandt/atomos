// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The places found by something other than their names: the city nearest
//! a position -- GNOME Weather's current location, which asked libgweather's
//! `gweather_location_find_nearest_city` -- and the city a zone of the tz
//! database stands for, such as the machine's own (decision 0206).
//!
//! Distance is the great circle's on a sphere, by the haversine formula:
//! only which city is nearest is asked, never how far, so the central
//! angle's haversine is compared and no radius of the Earth enters. A tie
//! goes to the smaller identifier, so the answer is the same for every run.

use crate::{Coordinates, Kind, Place, Table};

/// The haversine of the central angle between two places: 0 for one
/// place, 1 for two antipodes, and growing with the angle between them.
fn haversine(from: Coordinates, to: Coordinates) -> f64 {
    let from_latitude = from.latitude.to_radians();
    let to_latitude = to.latitude.to_radians();
    let half_latitude = (to_latitude - from_latitude) / 2.0;
    let half_longitude = (to.longitude - from.longitude).to_radians() / 2.0;
    half_latitude.sin().powi(2)
        + from_latitude.cos() * to_latitude.cos() * half_longitude.sin().powi(2)
}

impl Table {
    /// The city nearest `at` by great-circle distance, a tie going to the
    /// smaller identifier: libgweather's `find_nearest_city`. None where
    /// `at` is not finite or the table holds no city with coordinates; a
    /// named zone is no place, and is never the answer.
    #[must_use]
    pub fn nearest(&self, at: Coordinates) -> Option<&Place> {
        if !(at.latitude.is_finite() && at.longitude.is_finite()) {
            return None;
        }
        self.places()
            .iter()
            .filter(|place| place.kind == Kind::City)
            .filter_map(|place| {
                place
                    .coordinates
                    .map(|coordinates| (haversine(at, coordinates), place))
            })
            .min_by(|(near, place), (other, other_place)| {
                near.total_cmp(other)
                    .then_with(|| place.identifier.cmp(other_place.identifier))
            })
            .map(|(_, place)| place)
    }

    /// The city a zone of the tz database stands for: one whose zone is
    /// `zone` and whose English name is the zone's last component, an
    /// underscore read as a space -- `Europe/Berlin` is Berlin,
    /// `America/New_York` New York. None where no city is so named, as for
    /// `UTC` or `Etc/GMT+12`; a tie goes to the smaller identifier.
    #[must_use]
    pub fn of_zone(&self, zone: &str) -> Option<&Place> {
        let last = zone.rsplit_once('/').map_or(zone, |(_, last)| last);
        let name = last.replace('_', " ");
        self.places()
            .iter()
            .filter(|place| {
                place.kind == Kind::City && place.zone == zone && place.name.english == name
            })
            .min_by_key(|place| place.identifier)
    }
}

#[cfg(test)]
mod tests {
    use super::haversine;
    use crate::{COLUMNS, Coordinates, Table};

    /// A table of the header and the rows given.
    fn table(rows: &str) -> Table {
        let text = format!("{}\n{rows}", COLUMNS.join("\t"));
        Table::read(Box::leak(text.into_boxed_str())).unwrap_or_else(|error| {
            panic!("the test's table reads: {}", atomos_error::said(&error))
        })
    }

    /// The identifier of a place found.
    fn identifier(place: Option<&crate::Place>) -> Option<&'static str> {
        place.map(|place| place.identifier)
    }

    /// A position.
    fn at(latitude: f64, longitude: f64) -> Coordinates {
        Coordinates {
            latitude,
            longitude,
        }
    }

    #[test]
    fn the_haversine_grows_from_one_place_to_its_antipode() {
        assert!(haversine(at(52.5, 13.4), at(52.5, 13.4)).abs() < 1e-15);
        assert!((haversine(at(0.0, 0.0), at(0.0, 180.0)) - 1.0).abs() < 1e-12);
        assert!((haversine(at(90.0, 0.0), at(-90.0, 0.0)) - 1.0).abs() < 1e-12);
        let quarter = haversine(at(0.0, 0.0), at(0.0, 90.0));
        assert!((quarter - 0.5).abs() < 1e-12, "{quarter}");
    }

    #[test]
    fn the_nearest_city_is_found_across_the_date_line() {
        let read = table(
            "FJ/Suva\tcity\tSuva\t\t\t\tFiji\t\tFJ\tPacific/Fiji\t-18.1\t178.4\n\
             WS/Apia\tcity\tApia\t\t\t\tSamoa\t\tWS\tPacific/Apia\t-13.8\t-171.8\n\
             AU/Sydney\tcity\tSydney\t\t\t\tAustralia\t\tAU\tAustralia/Sydney\t-33.9\t151.2\n\
             @UTC\tnamed-zone\tCoordinated Universal Time (UTC)\t\t\t\t\t\t\tUTC\t\t",
        );
        assert_eq!(identifier(read.nearest(at(-17.0, -179.0))), Some("FJ/Suva"));
        assert_eq!(identifier(read.nearest(at(-14.0, -170.0))), Some("WS/Apia"));
        assert_eq!(
            identifier(read.nearest(at(-30.0, 150.0))),
            Some("AU/Sydney")
        );
    }

    #[test]
    fn a_tie_goes_to_the_smaller_identifier() {
        let read = table(
            "B/Two\tcity\tTwo\t\t\t\tB\t\tB\tUTC\t10\t0\n\
             A/One\tcity\tOne\t\t\t\tA\t\tA\tUTC\t-10\t0",
        );
        assert_eq!(identifier(read.nearest(at(0.0, 0.0))), Some("A/One"));
    }

    #[test]
    fn no_position_or_no_city_finds_nothing() {
        let read = table(
            "DE/Berlin\tcity\tBerlin\t\t\t\tGermany\t\tDE\tEurope/Berlin\t52.5\t13.4\n\
             X/Nowhere\tcity\tNowhere\t\t\t\t\t\t\tUTC\t\t\n\
             @UTC\tnamed-zone\tCoordinated Universal Time (UTC)\t\t\t\t\t\t\tUTC\t0\t0",
        );
        assert_eq!(identifier(read.nearest(at(f64::NAN, 0.0))), None);
        assert_eq!(identifier(read.nearest(at(0.0, f64::INFINITY))), None);
        assert_eq!(
            identifier(read.nearest(at(0.0, 0.0))),
            Some("DE/Berlin"),
            "a named zone at the position is no city, and a city without coordinates is nowhere"
        );
        let zones =
            table("@UTC\tnamed-zone\tCoordinated Universal Time (UTC)\t\t\t\t\t\t\tUTC\t0\t0");
        assert_eq!(identifier(zones.nearest(at(0.0, 0.0))), None);
    }

    #[test]
    fn a_zone_stands_for_the_city_it_is_named_for() {
        let read = table(
            "US/New York/New York\tcity\tNew York\t\tNew York\t\tUnited States\t\tUS\tAmerica/New_York\t40.7\t-74.0\n\
             US/New York/Albany\tcity\tAlbany\t\tNew York\t\tUnited States\t\tUS\tAmerica/New_York\t42.7\t-73.8\n\
             US/Indiana/Berlin\tcity\tBerlin\t\tIndiana\t\tUnited States\t\tUS\tAmerica/Indiana/Indianapolis\t39.8\t-86.2\n\
             ZZ/Berlin\tcity\tBerlin\t\t\t\tNowhere\t\tZZ\tEurope/Berlin\t52.5\t13.4\n\
             DE/Berlin/Berlin\tcity\tBerlin\t\tBerlin\t\tGermany\t\tDE\tEurope/Berlin\t52.5\t13.4\n\
             @UTC\tnamed-zone\tUTC\t\t\t\t\t\t\tUTC\t\t",
        );
        assert_eq!(
            identifier(read.of_zone("America/New_York")),
            Some("US/New York/New York")
        );
        assert_eq!(
            identifier(read.of_zone("Europe/Berlin")),
            Some("DE/Berlin/Berlin"),
            "two cities of the name: the smaller identifier"
        );
        assert_eq!(
            identifier(read.of_zone("UTC")),
            None,
            "a named zone is no city"
        );
        assert_eq!(identifier(read.of_zone("America/Berlin")), None);
        assert_eq!(identifier(read.of_zone("")), None);
    }
}
