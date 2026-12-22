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

    /// The great-circle distance to `other`, in metres, on a sphere of
    /// [`EARTH_RADIUS`]: within half a percent of the ellipsoid's, which is
    /// far below any radius a source gives. The angle between the two
    /// places' normal vectors is taken as `atan2(|a x b|, a . b)`, which,
    /// unlike the haversine's `asin`, stays exact for places on opposite
    /// sides of the Earth as for neighbours, and sees no edge at the
    /// antimeridian or the poles (Vincenty's formula on the sphere; Gade,
    /// "A Non-singular Horizontal Position Representation", 2010).
    #[must_use]
    pub fn distance(&self, other: &Self) -> f64 {
        let (a, b) = (self.normal(), other.normal());
        let cross = [
            a[1] * b[2] - a[2] * b[1],
            a[2] * b[0] - a[0] * b[2],
            a[0] * b[1] - a[1] * b[0],
        ];
        let sine = cross.iter().map(|value| value * value).sum::<f64>().sqrt();
        let cosine = a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
        EARTH_RADIUS * sine.atan2(cosine)
    }

    /// The place reached by going `north` and `east` metres from this one
    /// at once: along the great circle whose bearing is the two's and for
    /// their length, so that the distance to it is exactly that length up
    /// to half the circumference -- and the rest of the circle beyond --,
    /// across the antimeridian and over the poles alike. At a pole, north
    /// and east are those of the meridian the position names. For what the
    /// crate computes, held as [`Position::held`] holds it -- also where it
    /// goes nowhere, so that 180 is said -180 --; the radius is kept.
    #[must_use]
    pub(crate) fn travelled(self, north: f64, east: f64) -> Self {
        let length = north.hypot(east);
        let angle = length / EARTH_RADIUS;
        if !(angle > 0.0 && angle.is_finite()) {
            return Self::held(self.latitude, self.longitude, self.radius);
        }
        let (sin_latitude, cos_latitude) = self.latitude.to_radians().sin_cos();
        let (sin_longitude, cos_longitude) = wrapped(self.longitude).to_radians().sin_cos();
        // The unit vectors north and east in the tangent plane here.
        let northward = [
            -sin_latitude * cos_longitude,
            -sin_latitude * sin_longitude,
            cos_latitude,
        ];
        let eastward = [-sin_longitude, cos_longitude, 0.0];
        let here = self.normal();
        let (sine, cosine) = angle.sin_cos();
        let mut there = [0.0; 3];
        for (axis, value) in there.iter_mut().enumerate() {
            let heading = (northward[axis] * north + eastward[axis] * east) / length;
            *value = here[axis] * cosine + heading * sine;
        }
        Self::held(
            there[2].atan2(there[0].hypot(there[1])).to_degrees(),
            there[1].atan2(there[0]).to_degrees(),
            self.radius,
        )
    }

    /// The unit vector from the Earth's centre through this place (the
    /// n-vector), the longitude taken as [`wrapped`] so that the
    /// antimeridian's two spellings are one vector.
    fn normal(&self) -> [f64; 3] {
        let (sin_latitude, cos_latitude) = self.latitude.to_radians().sin_cos();
        let (sin_longitude, cos_longitude) = wrapped(self.longitude).to_radians().sin_cos();
        [
            cos_latitude * cos_longitude,
            cos_latitude * sin_longitude,
            sin_latitude,
        ]
    }
}

/// A finite longitude brought into -180 (included) to 180 (excluded)
/// degrees: one in that range as it is, to the last bit; 180, the same
/// meridian, as -180; any other by whole turns. `rem_euclid` may round a
/// remainder just below a turn up to the turn itself, which is taken as
/// none.
fn wrapped(longitude: f64) -> f64 {
    if (-180.0..180.0).contains(&longitude) {
        return longitude;
    }
    let turned = (longitude + 180.0).rem_euclid(360.0);
    if turned < 360.0 {
        turned - 180.0
    } else {
        -180.0
    }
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
    use proptest::prelude::{prop_assert, proptest};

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
        assert_eq!(Position::held(10.0, 540.0, 5.0).longitude(), -180.0);
        // Within the range a longitude is kept to the last bit.
        assert_eq!(Position::held(0.0, 1e-300, 1.0).longitude(), 1e-300);
        assert_eq!(Position::held(0.0, -180.0, 1.0).longitude(), -180.0);
        // Just west of -180 the remainder rounds up to a whole turn: the
        // meridian a bit away, never 180 itself.
        assert_eq!(
            Position::held(0.0, -180.000_000_000_000_03, 1.0).longitude(),
            -180.0
        );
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
        assert!((half - std::f64::consts::PI * EARTH_RADIUS).abs() < 1e-6);
        // The antimeridian's two spellings are one place, and across it
        // the distance is the short way round.
        let east = Position::new(-75.0, 180.0, 1.0).expect("east");
        let west = Position::new(-75.0, -180.0, 1.0).expect("west");
        assert_eq!(east.distance(&west), 0.0);
        let beyond = Position::new(0.0, -179.9, 1.0).expect("beyond");
        let before = Position::new(0.0, 179.9, 1.0).expect("before");
        let across = beyond.distance(&before);
        assert!(
            (across - 0.2 * EARTH_RADIUS.to_radians()).abs() < 1e-6,
            "{across}"
        );
        // Antipodes a metre apart are a metre short of half the Earth,
        // which the haversine's asin cannot resolve.
        let antipode = Position::new(0.0, -180.0 + 1.0 / EARTH_RADIUS.to_radians(), 1.0)
            .expect("nearly the antipode");
        let origin = Position::new(0.0, 0.0, 1.0).expect("the origin");
        let short = std::f64::consts::PI * EARTH_RADIUS - origin.distance(&antipode);
        assert!((short - 1.0).abs() < 1e-6, "{short}");
    }

    #[test]
    fn travelling_goes_the_distance_said_and_nowhere_for_none() {
        let start = Position::new(-75.0, 179.9, 7.0).expect("a place");
        assert_eq!(start.travelled(0.0, 0.0), start);
        let antimeridian = Position::new(-75.0, 180.0, 7.0).expect("a place");
        assert_eq!(antimeridian.travelled(0.0, 0.0).longitude(), -180.0);
        // East across the antimeridian.
        let east = start.travelled(0.0, 10_000.0);
        assert!(east.longitude() < -179.0, "{east}");
        assert!((start.distance(&east) - 10_000.0).abs() < 1e-6);
        assert_eq!(east.radius(), 7.0);
        // North over the pole, down the meridian opposite.
        let pole = Position::new(89.99, 10.0, 1.0).expect("near the pole");
        let over = pole.travelled(2.0 * 0.01 * EARTH_RADIUS.to_radians(), 0.0);
        assert!((over.latitude() - 89.99).abs() < 1e-9, "{over}");
        assert!((over.longitude() + 170.0).abs() < 1e-6, "{over}");
        // From a pole, north is the named meridian's.
        let top = Position::new(90.0, 45.0, 1.0).expect("the north pole");
        let down = top.travelled(-1_000.0, 0.0);
        assert!((down.longitude() - 45.0).abs() < 1e-6, "{down}");
        assert!((top.distance(&down) - 1_000.0).abs() < 1e-6);
    }

    /// A latitude on the whole sphere, the poles and the equator drawn
    /// exactly as often as a band of them.
    fn any_latitude() -> impl proptest::strategy::Strategy<Value = f64> {
        proptest::prop_oneof![
            proptest::strategy::Just(-90.0),
            proptest::strategy::Just(90.0),
            proptest::strategy::Just(0.0),
            -90.0_f64..=90.0,
        ]
    }

    /// A longitude on the whole circle, both spellings of the antimeridian
    /// and the prime meridian drawn exactly as often as the rest.
    fn any_longitude() -> impl proptest::strategy::Strategy<Value = f64> {
        proptest::prop_oneof![
            proptest::strategy::Just(-180.0),
            proptest::strategy::Just(180.0),
            proptest::strategy::Just(0.0),
            -180.0_f64..=180.0,
        ]
    }

    proptest! {
        #[test]
        fn distances_are_a_metric_on_the_whole_sphere(
            places in proptest::array::uniform3((any_latitude(), any_longitude())),
        ) {
            let [a, b, c] = places.map(|(latitude, longitude)| {
                Position::new(latitude, longitude, 1.0).expect("a place")
            });
            let ab = a.distance(&b);
            // Symmetric to the last bit: the cross product's length and the dot
            // product are the same either way round.
            prop_assert!(ab.to_bits() == b.distance(&a).to_bits());
            prop_assert!((0.0..=std::f64::consts::PI * EARTH_RADIUS).contains(&ab));
            prop_assert!(a.distance(&a) < 1e-6);
            prop_assert!(ab <= a.distance(&c) + c.distance(&b) + 1e-6);
        }

        #[test]
        fn a_place_is_one_place_however_its_longitude_is_said(
            latitude in any_latitude(),
            longitude in any_longitude(),
            other in any_longitude(),
            turns in -3_i32..=3,
        ) {
            let place = Position::new(latitude, longitude, 1.0).expect("a place");
            let turned = Position::held(latitude, longitude + 360.0 * f64::from(turns), 1.0);
            prop_assert!((-180.0..180.0).contains(&turned.longitude()));
            prop_assert!(place.distance(&turned) < 1e-6);
            for pole in [-90.0, 90.0] {
                let named = Position::new(pole, longitude, 1.0).expect("a pole");
                let renamed = Position::new(pole, other, 1.0).expect("a pole");
                prop_assert!(named.distance(&renamed) < 1e-6);
            }
        }

        #[test]
        fn travelling_goes_the_distance_said_from_anywhere(
            latitude in any_latitude(),
            longitude in any_longitude(),
            north in -2e7_f64..2e7,
            east in -2e7_f64..2e7,
        ) {
            let start = Position::new(latitude, longitude, 1.0).expect("a place");
            let end = start.travelled(north, east);
            let length = north.hypot(east);
            let expected = if length <= std::f64::consts::PI * EARTH_RADIUS {
                length
            } else {
                2.0 * std::f64::consts::PI * EARTH_RADIUS - length
            };
            prop_assert!((start.distance(&end) - expected).abs() < 1e-3, "{start} {end}");
        }
    }
}
