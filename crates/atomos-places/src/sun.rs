// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-item.vala`; ported to Rust, the sun's state its elevation
//! now, by one computation of its position in place of two algorithms.
//!
//! The sun at a place: how high it stands there, the light that follows
//! from it -- the colour of a world clock's time, the Weather's day or
//! night -- and the day's sunrise and sunset. It replaces GNOME Clocks'
//! `src/twilight.c` (the sunrise equation upstream coloured a clock with,
//! `World.Item.calculate_riseset`, `src/world-item.vala:257-381`) and
//! libgweather's `sun.c` (the sunrise and sunset its standalone page
//! printed) with one computation: the solar position of the U.S. National
//! Oceanic and Atmospheric Administration's solar calculator, after Jean
//! Meeus's *Astronomical Algorithms* (the Clocks' porting specification,
//! section 9, F1 to F3).
//!
//! Upstream's two algorithms disagreed by minutes, and the first misjudged
//! the polar seasons (`is_in_north_summer` tested `6 >= month && month <=
//! 8`, true from January to June) and lost whole days to an `int`. Here a
//! clock's colour is the sun's elevation now -- day above -0.833 degrees,
//! the upper limb on the horizon through the refraction of the standard
//! atmosphere; civil, nautical and astronomical twilight above -6, -12 and
//! -18 -- which holds at the poles, where rise and set do not exist; and a
//! day's sunrise and sunset are the instants the elevation crosses -0.833
//! degrees within that local date, found by stepping through the day and
//! halving the step around each crossing.
//!
//! The elevation is the sun's centre, geometric: refraction is only in the
//! -0.833 degrees. The algorithm is accurate to about a minute of time for
//! the rise and set within 72 degrees of the equator, which the tests hold
//! to the U.S. Naval Observatory's published times.

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::Coordinates;

/// The light at a place, as a world clock's time is coloured by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SunState {
    /// No place to tell: a zone without coordinates, such as UTC.
    #[default]
    None,
    /// The sun more than 18 degrees below the horizon.
    Night,
    /// Astronomical twilight: 12 to 18 degrees below.
    Astronomical,
    /// Nautical twilight: 6 to 12 degrees below.
    Nautical,
    /// Civil twilight: from 6 degrees below to sunrise or sunset.
    Civil,
    /// The sun up.
    Day,
}

impl SunState {
    /// Every state's style class, in the order of the states.
    pub const CLASSES: [&'static str; 6] = ["none", "night", "astro", "naut", "civil", "day"];

    /// The word the state is written with: its style class, upstream's
    /// `as_css`.
    #[must_use]
    pub fn word(self) -> &'static str {
        let index = match self {
            Self::None => 0,
            Self::Night => 1,
            Self::Astronomical => 2,
            Self::Nautical => 3,
            Self::Civil => 4,
            Self::Day => 5,
        };
        Self::CLASSES[index]
    }
}

/// The elevation of the sun's centre at sunrise and sunset: its radius and
/// the refraction at the horizon, in degrees.
pub const HORIZON: f64 = -0.833;

/// The elevations each twilight ends at, in degrees.
const CIVIL: f64 = -6.0;
/// See [`CIVIL`].
const NAUTICAL: f64 = -12.0;
/// See [`CIVIL`].
const ASTRONOMICAL: f64 = -18.0;

/// The seconds between the samples a day is searched at.
const STEP: f64 = 300.0;

/// The halvings that narrow a crossing from [`STEP`] to well below a
/// second.
const HALVINGS: u32 = 20;

/// The seconds of a day.
const DAY_SECONDS: f64 = 86_400.0;

/// The Julian day of the Unix epoch.
const UNIX_EPOCH_JULIAN_DAY: f64 = 2_440_587.5;

/// The Julian day of J2000.0.
const J2000: f64 = 2_451_545.0;

/// The elevation of the sun's centre over a place at an instant, in
/// degrees, without refraction.
#[must_use]
pub fn elevation(at: Timestamp, place: Coordinates) -> f64 {
    elevation_at(seconds_of(at), place)
}

/// An instant as seconds since the Unix epoch.
fn seconds_of(at: Timestamp) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "seconds since 1970 within jiff's range fit a double's 53 bits whole"
    )]
    let whole = at.as_second() as f64;
    whole + f64::from(at.subsec_nanosecond()) * 1e-9
}

/// The elevation at a moment in seconds since the Unix epoch, by NOAA's
/// solar calculator.
fn elevation_at(seconds: f64, place: Coordinates) -> f64 {
    let julian_day = seconds / DAY_SECONDS + UNIX_EPOCH_JULIAN_DAY;
    let century = (julian_day - J2000) / 36_525.0;
    let mean_longitude =
        (280.466_46 + century * (36_000.769_83 + century * 0.000_303_2)).rem_euclid(360.0);
    let mean_anomaly = 357.529_11 + century * (35_999.050_29 - 0.000_153_7 * century);
    let eccentricity = 0.016_708_634 - century * (0.000_042_037 + 0.000_000_126_7 * century);
    let anomaly = mean_anomaly.to_radians();
    let centre = anomaly.sin() * (1.914_602 - century * (0.004_817 + 0.000_014 * century))
        + (2.0 * anomaly).sin() * (0.019_993 - 0.000_101 * century)
        + (3.0 * anomaly).sin() * 0.000_289;
    let true_longitude = mean_longitude + centre;
    let node = (125.04 - 1_934.136 * century).to_radians();
    let apparent_longitude = (true_longitude - 0.005_69 - 0.004_78 * node.sin()).to_radians();
    let mean_obliquity = 23.0
        + (26.0
            + (21.448 - century * (46.815 + century * (0.000_59 - century * 0.001_813))) / 60.0)
            / 60.0;
    let obliquity = (mean_obliquity + 0.002_56 * node.cos()).to_radians();
    let declination = (obliquity.sin() * apparent_longitude.sin()).asin();
    let y = (obliquity / 2.0).tan().powi(2);
    let longitude = mean_longitude.to_radians();
    let equation_of_time = 4.0
        * (y * (2.0 * longitude).sin() - 2.0 * eccentricity * anomaly.sin()
            + 4.0 * eccentricity * y * anomaly.sin() * (2.0 * longitude).cos()
            - 0.5 * y * y * (4.0 * longitude).sin()
            - 1.25 * eccentricity * eccentricity * (2.0 * anomaly).sin())
        .to_degrees();
    // The true solar time, in minutes of its day: the minutes since the
    // epoch, a midnight of UT, moved by the equation of time and the
    // longitude, within the day by its own remainder -- the whole days
    // since the epoch fall away with it, so no time of day of the clock is
    // counted here.
    let solar_minutes =
        (seconds / 60.0 + equation_of_time + 4.0 * place.longitude).rem_euclid(1_440.0);
    let hour_angle = (solar_minutes / 4.0 - 180.0).to_radians();
    let latitude = place.latitude.to_radians();
    let sine =
        latitude.sin() * declination.sin() + latitude.cos() * declination.cos() * hour_angle.cos();
    sine.clamp(-1.0, 1.0).asin().to_degrees()
}

/// The light at a place at an instant; [`SunState::None`] without
/// coordinates, or with coordinates that are not finite numbers.
#[must_use]
pub fn state(at: Timestamp, place: Option<Coordinates>) -> SunState {
    let Some(place) =
        place.filter(|place| place.latitude.is_finite() && place.longitude.is_finite())
    else {
        return SunState::None;
    };
    let height = elevation(at, place);
    if height > HORIZON {
        SunState::Day
    } else if height > CIVIL {
        SunState::Civil
    } else if height > NAUTICAL {
        SunState::Nautical
    } else if height > ASTRONOMICAL {
        SunState::Astronomical
    } else {
        SunState::Night
    }
}

/// A day's sunrise and sunset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Day {
    /// The instant the sun rises; `None` on a day it does not.
    pub rise: Option<Timestamp>,
    /// The instant the sun sets; `None` on a day it does not.
    pub set: Option<Timestamp>,
}

/// The sunrise and sunset that fall on a local date in a zone at a place:
/// the first instant of each within the date. Either is `None` where it
/// does not happen that date -- the polar day and night, and the date
/// whose sunset falls after its midnight.
#[must_use]
pub fn day(date: Date, zone: &TimeZone, place: Coordinates) -> Day {
    let start = midnight(date, zone);
    let end = date.tomorrow().ok().and_then(|next| midnight(next, zone));
    let (Some(start), Some(end)) = (start, end) else {
        return Day {
            rise: None,
            set: None,
        };
    };
    let mut rise = None;
    let mut set = None;
    let above = |seconds: f64| elevation_at(seconds, place) - HORIZON;
    let mut from = start;
    let mut height = above(from);
    while from < end && (rise.is_none() || set.is_none()) {
        let to = (from + STEP).min(end);
        let next = above(to);
        if height <= 0.0 && next > 0.0 && rise.is_none() {
            rise = crossing(from, to, &above);
        } else if height > 0.0 && next <= 0.0 && set.is_none() {
            set = crossing(from, to, &above);
        }
        from = to;
        height = next;
    }
    Day { rise, set }
}

/// The first moment of a local date in a zone, in seconds since the Unix
/// epoch; `None` beyond the times jiff counts.
fn midnight(date: Date, zone: &TimeZone) -> Option<f64> {
    zone.to_ambiguous_zoned_datetime(date.to_datetime(jiff::civil::Time::midnight()))
        .compatible()
        .ok()
        .map(|moment| seconds_of(moment.timestamp()))
}

/// The instant between `from` and `to` where `above` changes its sign,
/// narrowed by halving, to the nearest second.
fn crossing(mut from: f64, mut to: f64, above: &dyn Fn(f64) -> f64) -> Option<Timestamp> {
    let rising = above(from) <= 0.0;
    for _ in 0..HALVINGS {
        let middle = f64::midpoint(from, to);
        if (above(middle) <= 0.0) == rising {
            from = middle;
        } else {
            to = middle;
        }
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a moment within jiff's range, rounded to its second, fits 64 bits"
    )]
    let second = f64::midpoint(from, to).round() as i64;
    Timestamp::from_second(second).ok()
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use jiff::civil::date;
    use jiff::tz::{TimeZone, offset};

    use super::{Day, SunState, crossing, day, elevation, state};
    use crate::Coordinates;

    /// Greenwich.
    const GREENWICH: Coordinates = Coordinates {
        latitude: 51.48,
        longitude: 0.0,
    };

    /// An instant from its RFC 3339 text.
    fn instant(text: &str) -> Timestamp {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    #[test]
    fn the_sun_stands_highest_at_noon_in_june() {
        let noon = elevation(instant("2026-06-21T12:02:00Z"), GREENWICH);
        assert!((noon - 62.0).abs() < 0.2, "{noon}");
        let midnight = elevation(instant("2026-06-21T00:02:00Z"), GREENWICH);
        assert!((midnight + 15.0).abs() < 0.2, "{midnight}");
    }

    #[test]
    fn every_state_follows_the_elevation() {
        let at = |text| state(instant(text), Some(GREENWICH));
        assert_eq!(at("2026-12-21T12:00:00Z"), SunState::Day);
        assert_eq!(at("2026-12-21T16:10:00Z"), SunState::Civil);
        assert_eq!(at("2026-12-21T16:50:00Z"), SunState::Nautical);
        assert_eq!(at("2026-12-21T17:30:00Z"), SunState::Astronomical);
        assert_eq!(at("2026-12-21T22:00:00Z"), SunState::Night);
        assert_eq!(state(instant("2026-12-21T12:00:00Z"), None), SunState::None);
        let nowhere = Coordinates {
            latitude: f64::NAN,
            longitude: 0.0,
        };
        assert_eq!(
            state(instant("2026-12-21T12:00:00Z"), Some(nowhere)),
            SunState::None
        );
    }

    #[test]
    fn every_state_has_upstream_s_class() {
        let states = [
            SunState::None,
            SunState::Night,
            SunState::Astronomical,
            SunState::Nautical,
            SunState::Civil,
            SunState::Day,
        ];
        let classes: Vec<&str> = states.into_iter().map(SunState::word).collect();
        assert_eq!(classes, SunState::CLASSES);
        assert_eq!(SunState::default(), SunState::None);
    }

    #[test]
    fn a_day_has_its_rise_and_set() {
        let found = day(date(2026, 6, 21), &TimeZone::UTC, GREENWICH);
        let rise = found.rise.map(|at| at.to_string());
        assert!(
            rise.as_deref()
                .is_some_and(|rise| rise.starts_with("2026-06-21T03:4")),
            "{rise:?}"
        );
        assert!(found.set.is_some());
    }

    #[test]
    fn a_polar_day_has_neither() {
        let tromso = Coordinates {
            latitude: 69.65,
            longitude: 18.96,
        };
        assert_eq!(
            day(date(2026, 6, 21), &TimeZone::fixed(offset(2)), tromso),
            Day {
                rise: None,
                set: None
            }
        );
    }

    #[test]
    fn a_date_beyond_jiff_s_range_has_no_sun() {
        assert_eq!(
            day(date(9999, 12, 31), &TimeZone::UTC, GREENWICH),
            Day {
                rise: None,
                set: None
            }
        );
    }

    #[test]
    fn a_crossing_beyond_jiff_s_range_is_none() {
        assert_eq!(crossing(1e18, 1e18 + 1.0, &|seconds| seconds), None);
    }
}
