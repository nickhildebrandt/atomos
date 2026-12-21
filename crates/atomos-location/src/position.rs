// SPDX-License-Identifier: Apache-2.0

//! A position on the Earth: a latitude and a longitude in degrees on WGS 84,
//! the datum every source and every consumer of atomos's positions uses, and
//! how far from it the true place may be, in metres -- the radius the
//! freedesktop portal calls `Accuracy` and the Geolocation API `accuracy`.
//!
//! A position is a type with an invariant: its numbers are finite, the
//! latitude within +-90 and the longitude within +-180 degrees, and the
//! radius positive and no larger than half the Earth's circumference.
//! Whatever a source answers is held to it once, here, so that no consumer
//! meets a position that is no place.

use std::fmt;

/// The Earth's mean radius in metres (IUGG's R1 of WGS 84): what a
/// distance on the sphere is measured with.
pub const EARTH_RADIUS: f64 = 6_371_008.8;

/// The largest radius a position may have: half the Earth's circumference,
/// the distance between any two places on it.
pub const LARGEST_RADIUS: f64 = std::f64::consts::PI * EARTH_RADIUS;

/// What makes a position no place.
#[derive(Debug, Clone, Copy, PartialEq, thiserror::Error)]
pub enum Error {
    /// A latitude beyond the poles, or not a number.
    #[error("the latitude {0} is not between -90 and 90 degrees")]
    Latitude(f64),
    /// A longitude beyond the antimeridian, or not a number.
    #[error("the longitude {0} is not between -180 and 180 degrees")]
    Longitude(f64),
    /// A radius that is no distance on the Earth, or not a number.
    #[error("the radius {0} m is not a distance on the Earth")]
    Radius(f64),
}

/// A position, and the radius around it the true place is within.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Position {
    latitude: f64,
    longitude: f64,
    radius: f64,
}

impl Position {
    /// A position at `latitude` and `longitude`, in degrees, within
    /// `radius` metres.
    ///
    /// # Errors
    ///
    /// [`Error`] where any of the three is no such value on the Earth.
    pub fn new(latitude: f64, longitude: f64, radius: f64) -> Result<Self, Error> {
        if !(-90.0..=90.0).contains(&latitude) {
            return Err(Error::Latitude(latitude));
        }
        if !(-180.0..=180.0).contains(&longitude) {
            return Err(Error::Longitude(longitude));
        }
        if !(radius > 0.0 && radius <= LARGEST_RADIUS) {
            return Err(Error::Radius(radius));
        }
        Ok(Self {
            latitude,
            longitude,
            radius,
        })
    }

    /// A position from numbers that are brought onto the Earth: the
    /// latitude held to the poles, the longitude brought back into +-180
    /// degrees, the radius held to a distance on the Earth -- what is no
    /// number at all becoming the nearest that is. For what the crate
    /// computes from a position, never for what a source says.
    #[must_use]
    pub(crate) fn held(latitude: f64, longitude: f64, radius: f64) -> Self {
        let finite = |value: f64| if value.is_finite() { value } else { 0.0 };
        Self {
            latitude: finite(latitude).clamp(-90.0, 90.0),
            longitude: wrapped(finite(longitude)),
            radius: finite(radius).clamp(f64::MIN_POSITIVE, LARGEST_RADIUS),
        }
    }

    /// The latitude, in degrees north.
    #[must_use]
    pub fn latitude(&self) -> f64 {
        self.latitude
    }

    /// The longitude, in degrees east.
    #[must_use]
    pub fn longitude(&self) -> f64 {
        self.longitude
    }

    /// The radius the true place is within, in metres.
    #[must_use]
    pub fn radius(&self) -> f64 {
        self.radius
    }

    /// The same place, said to be within `radius` metres where that is
    /// wider than its own: a position is never made more certain than its
    /// source said it is.
    #[must_use]
    pub fn widened(self, radius: f64) -> Self {
        Self {
            radius: self.radius.max(radius.min(LARGEST_RADIUS)),
            ..self
        }
    }

    /// The great-circle distance to `other`, in metres, by the haversine
    /// formula on a sphere of [`EARTH_RADIUS`]: within half a percent of
    /// the ellipsoid's, which is far below any radius a source gives.
    #[must_use]
    pub fn distance(&self, other: &Self) -> f64 {
        let (phi1, phi2) = (self.latitude.to_radians(), other.latitude.to_radians());
        let delta_phi = phi2 - phi1;
        let delta_lambda = (other.longitude - self.longitude).to_radians();
        let half = (delta_phi / 2.0).sin().powi(2)
            + phi1.cos() * phi2.cos() * (delta_lambda / 2.0).sin().powi(2);
        2.0 * EARTH_RADIUS * half.sqrt().min(1.0).asin()
    }
}

/// A finite longitude brought back into -180 to 180 degrees.
fn wrapped(longitude: f64) -> f64 {
    (longitude + 180.0).rem_euclid(360.0) - 180.0
}

impl fmt::Display for Position {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:.5}, {:.5} within {:.0} m",
            self.latitude, self.longitude, self.radius
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{EARTH_RADIUS, Error, LARGEST_RADIUS, Position};

    #[test]
    fn a_place_on_the_earth_is_a_position_and_says_itself() {
        let berlin = Position::new(52.52, 13.405, 100.0).expect("a position");
        assert_eq!(berlin.latitude(), 52.52);
        assert_eq!(berlin.longitude(), 13.405);
        assert_eq!(berlin.radius(), 100.0);
        assert_eq!(berlin.to_string(), "52.52000, 13.40500 within 100 m");
        // The poles and the antimeridian are places too.
        assert!(Position::new(90.0, 180.0, 1.0).is_ok());
        assert!(Position::new(-90.0, -180.0, LARGEST_RADIUS).is_ok());
    }

    #[test]
    fn what_is_no_place_is_refused_by_what_is_wrong() {
        assert_eq!(Position::new(90.5, 0.0, 1.0), Err(Error::Latitude(90.5)));
        assert!(matches!(
            Position::new(f64::NAN, 0.0, 1.0),
            Err(Error::Latitude(_))
        ));
        assert_eq!(
            Position::new(0.0, -180.1, 1.0),
            Err(Error::Longitude(-180.1))
        );
        assert!(matches!(
            Position::new(0.0, f64::INFINITY, 1.0),
            Err(Error::Longitude(_))
        ));
        assert_eq!(Position::new(0.0, 0.0, 0.0), Err(Error::Radius(0.0)));
        assert_eq!(Position::new(0.0, 0.0, -1.0), Err(Error::Radius(-1.0)));
        assert!(matches!(
            Position::new(0.0, 0.0, f64::NAN),
            Err(Error::Radius(_))
        ));
        assert!(matches!(
            Position::new(0.0, 0.0, LARGEST_RADIUS * 1.01),
            Err(Error::Radius(_))
        ));
        assert_eq!(
            Error::Radius(0.0).to_string(),
            "the radius 0 m is not a distance on the Earth"
        );
        assert_eq!(
            Error::Latitude(91.0).to_string(),
            "the latitude 91 is not between -90 and 90 degrees"
        );
        assert_eq!(
            Error::Longitude(181.0).to_string(),
            "the longitude 181 is not between -180 and 180 degrees"
        );
    }

    #[test]
    fn a_position_is_only_ever_widened() {
        let place = Position::new(1.0, 2.0, 500.0).expect("a position");
        assert_eq!(place.widened(2_000.0).radius(), 2_000.0);
        assert_eq!(place.widened(10.0).radius(), 500.0);
        assert_eq!(place.widened(f64::INFINITY).radius(), LARGEST_RADIUS);
        assert_eq!(place.widened(2_000.0).latitude(), 1.0);
    }

    #[test]
    fn numbers_computed_from_a_position_are_held_onto_the_earth() {
        let held = Position::held(95.0, 190.0, 0.0);
        assert_eq!(held.latitude(), 90.0);
        assert_eq!(held.longitude(), -170.0);
        assert_eq!(held.radius(), f64::MIN_POSITIVE);
        let held = Position::held(f64::NAN, f64::INFINITY, f64::NAN);
        assert_eq!((held.latitude(), held.longitude()), (0.0, 0.0));
        assert_eq!(held.radius(), f64::MIN_POSITIVE);
        let held = Position::held(-95.0, -180.0, f64::MAX);
        assert_eq!(held.latitude(), -90.0);
        assert_eq!(held.longitude(), -180.0);
        assert_eq!(held.radius(), LARGEST_RADIUS);
        assert_eq!(Position::held(10.0, 180.0, 5.0).longitude(), -180.0);
    }

    #[test]
    fn distances_are_great_circles() {
        let berlin = Position::new(52.5200, 13.4050, 1.0).expect("Berlin");
        let paris = Position::new(48.8566, 2.3522, 1.0).expect("Paris");
        let distance = berlin.distance(&paris);
        // 877.5 km along the great circle.
        assert!((distance - 877_500.0).abs() < 2_000.0, "{distance}");
        assert_eq!(berlin.distance(&berlin), 0.0);
        let north = Position::new(90.0, 0.0, 1.0).expect("the north pole");
        let south = Position::new(-90.0, 0.0, 1.0).expect("the south pole");
        let half = north.distance(&south);
        assert!((half - std::f64::consts::PI * EARTH_RADIUS).abs() < 1.0);
    }
}
