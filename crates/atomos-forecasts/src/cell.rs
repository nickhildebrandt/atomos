// SPDX-License-Identifier: Apache-2.0

//! The cell a position falls in (decision 0206, point 3): the one place MET
//! Norway is asked for, whatever position a caller gives.
//!
//! **Rows** are 0.02 degrees of latitude high: a position's row is the
//! multiple of 0.02 nearest its latitude, from -90 to 90. **Columns** are
//! 0.02 x k degrees of longitude wide, where k is the smallest whole number
//! at least 1/cos of the row's latitude, at most [`WIDEST`]: so that a
//! cell is about 2 km wide at every latitude -- from 2.2 km to 4.5 km
//! wherever k is under its cap, which it is up to 89.36 degrees -- and its
//! centre is written with two decimals at most, under MET's limit of four
//! and the location service's approximate grid (decision 0201).
//!
//! A position's column is the one whose centre is nearest it on the
//! circle of its latitude. The centres of a row are the multiples of the
//! width from -180 degrees up to, and not including, 180 -- one meridian,
//! whose centre is written -180 -- so where the width does not divide 360,
//! the last column and the first are closer across the antimeridian than
//! a width, and a position between them is in the nearer, the first where
//! both are as near.
//!
//! Every centre is held in hundredths of a degree, whole numbers, so that
//! its text is exact and a centre falls into its own cell again.

use std::fmt;

/// How many rows a degree of latitude holds: rows of 0.02 degrees.
const ROWS_PER_DEGREE: f64 = 50.0;

/// The row of either pole.
const POLE: i64 = 4_500;

/// The most rows of 0.02 degrees a column is wide: 1.8 degrees, at the
/// poles' edge.
pub const WIDEST: i64 = 90;

/// A half turn, in hundredths of a degree.
const HALF_TURN: i64 = 18_000;

/// A cell: a row of latitude and a column of longitude in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cell {
    /// The row, from -4500 to 4500: the centre's latitude is 0.02 times it.
    row: i64,
    /// The column: the centre's longitude is 0.02 times `width` times it.
    column: i64,
    /// How many rows of 0.02 degrees one column is wide.
    width: i64,
}

atomos_error::error! {
    /// Why a position has no cell.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Outside {
        /// The latitude is no number from -90 to 90.
        #[error("the latitude is no number of degrees from -90 to 90")]
        Latitude,
        /// The longitude is no number from -180 to 180.
        #[error("the longitude is no number of degrees from -180 to 180")]
        Longitude,
    }
}

impl Outside {
    /// The parameter a call names it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Latitude => "latitude",
            Self::Longitude => "longitude",
        }
    }
}

/// How many rows of 0.02 degrees a column of `row` is wide: the smallest
/// whole number at least 1/cos of its latitude, at most [`WIDEST`].
fn width(row: i64) -> i64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a row is at most 4500 from naught, exact in a double"
    )]
    let latitude = (row as f64 / ROWS_PER_DEGREE).to_radians();
    let widened = (1.0 / latitude.cos()).ceil();
    // At a pole the cosine is a rounding's width from naught, and its
    // inverse far past the cap; never below one.
    #[expect(clippy::cast_precision_loss, reason = "90, exact in a double")]
    let cap = WIDEST as f64;
    if widened >= 1.0 && widened < cap {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a whole number from 1 to 89, held just above"
        )]
        let width = widened as i64;
        width
    } else {
        WIDEST
    }
}

/// `value` rounded to the nearest whole number, where it is within the
/// range a cell's row or column has.
fn whole(value: f64) -> i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a row or column of a position within its bounds, at most 9000 from naught"
    )]
    let whole = value.round() as i64;
    whole
}

/// `hundredths` of a degree as the shortest text that says them: two
/// decimals at most, none that are naught at the end.
fn written(hundredths: i64) -> String {
    let sign = if hundredths < 0 { "-" } else { "" };
    let whole = hundredths.unsigned_abs() / 100;
    match hundredths.unsigned_abs() % 100 {
        0 => format!("{sign}{whole}"),
        part if part % 10 == 0 => format!("{sign}{whole}.{}", part / 10),
        part => format!("{sign}{whole}.{part:02}"),
    }
}

impl Cell {
    /// The cell of the position at `latitude` and `longitude`, in degrees.
    ///
    /// # Errors
    ///
    /// [`Outside`], where either is no number of its range.
    pub fn of(latitude: f64, longitude: f64) -> Result<Self, Outside> {
        if !(-90.0..=90.0).contains(&latitude) {
            return Err(Outside::Latitude);
        }
        if !(-180.0..=180.0).contains(&longitude) {
            return Err(Outside::Longitude);
        }
        let row = whole(latitude * ROWS_PER_DEGREE).clamp(-POLE, POLE);
        let width = width(row);
        // The columns whose centres lie from -180 degrees to below 180.
        let step = 2 * width;
        let first = -(HALF_TURN / step);
        let last = (HALF_TURN - 1) / step;
        #[expect(
            clippy::cast_precision_loss,
            reason = "a width is at most 90, exact in a double"
        )]
        let step_degrees = step as f64 / 100.0;
        let nearest = whole(longitude / step_degrees).clamp(first, last);
        // Past the last centre, the first across the antimeridian may be
        // nearer: the nearer of the two, the first where both are as near.
        #[expect(
            clippy::cast_precision_loss,
            reason = "a column is at most 9000 from naught, exact in a double"
        )]
        let around = |column: i64| {
            let apart = (column as f64 * step_degrees - longitude).rem_euclid(360.0);
            apart.min(360.0 - apart)
        };
        let column = if nearest == last && around(first) <= around(last) {
            first
        } else {
            nearest
        };
        Ok(Self { row, column, width })
    }

    /// The cell whose centre is the position at `latitude` and
    /// `longitude`, exactly; none where it is no cell's centre.
    #[must_use]
    pub fn centred_at(latitude: f64, longitude: f64) -> Option<Self> {
        Self::of(latitude, longitude).ok().filter(|cell| {
            cell.latitude().to_bits() == latitude.to_bits()
                && cell.longitude().to_bits() == longitude.to_bits()
        })
    }

    /// The latitude of its centre, in hundredths of a degree.
    #[must_use]
    pub fn latitude_hundredths(&self) -> i64 {
        2 * self.row
    }

    /// The longitude of its centre, in hundredths of a degree.
    #[must_use]
    pub fn longitude_hundredths(&self) -> i64 {
        2 * self.width * self.column
    }

    /// The latitude of its centre, in degrees.
    #[must_use]
    pub fn latitude(&self) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "at most 9000 hundredths, exact in a double"
        )]
        let hundredths = self.latitude_hundredths() as f64;
        hundredths / 100.0
    }

    /// The longitude of its centre, in degrees.
    #[must_use]
    pub fn longitude(&self) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "at most 18000 hundredths, exact in a double"
        )]
        let hundredths = self.longitude_hundredths() as f64;
        hundredths / 100.0
    }

    /// How wide a column of it is, in hundredths of a degree.
    #[must_use]
    pub fn width_hundredths(&self) -> i64 {
        2 * self.width
    }

    /// Its centre as MET's query asks for it: `lat=59.92&lon=10.76`,
    /// written by the one writer of a query (RFC 3986); a number's digits,
    /// `-` and `.` are unreserved, so it is written as it is.
    #[must_use]
    pub fn query(&self) -> String {
        let mut query = atomos_uri::Query::default();
        query.push("lat", written(self.latitude_hundredths()));
        query.push("lon", written(self.longitude_hundredths()));
        query.to_string()
    }

    /// The name of the file it is kept in, in the cache: `59.92,10.76.json`.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{self}.json")
    }
}

impl fmt::Display for Cell {
    /// Its centre, latitude and longitude: `59.92,10.76`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{},{}",
            written(self.latitude_hundredths()),
            written(self.longitude_hundredths())
        )
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::{Cell, Outside, WIDEST, width, written};

    /// Metres in a degree of a great circle, on a sphere of the Earth's
    /// mean radius.
    const METRES_PER_DEGREE: f64 = 111_195.0;

    #[test]
    fn oslo_s_position_is_asked_as_its_cell_s_centre() {
        let cell = Cell::of(59.913_868, 10.752_245).expect("a cell");
        assert_eq!(cell.query(), "lat=59.92&lon=10.76");
        assert_eq!(cell.to_string(), "59.92,10.76");
        assert_eq!(cell.file_name(), "59.92,10.76.json");
        assert_eq!((cell.latitude(), cell.longitude()), (59.92, 10.76));
        assert_eq!(cell.width_hundredths(), 4);
    }

    #[test]
    fn a_centre_is_written_with_no_naught_at_its_end() {
        assert_eq!(written(0), "0");
        assert_eq!(written(-4), "-0.04");
        assert_eq!(written(1080), "10.8");
        assert_eq!(written(-18_000), "-180");
        assert_eq!(written(5992), "59.92");
        let equator = Cell::of(0.004, -0.009).expect("a cell");
        assert_eq!(equator.query(), "lat=0&lon=0");
        let south = Cell::of(-33.868_8, 151.209_3).expect("a cell");
        assert_eq!(south.query(), "lat=-33.86&lon=151.2");
    }

    #[test]
    fn a_position_beyond_the_earth_or_no_number_has_no_cell() {
        for (latitude, longitude, outside) in [
            (90.01, 0.0, Outside::Latitude),
            (-90.01, 0.0, Outside::Latitude),
            (f64::NAN, 0.0, Outside::Latitude),
            (f64::INFINITY, 0.0, Outside::Latitude),
            (0.0, 180.01, Outside::Longitude),
            (0.0, -180.01, Outside::Longitude),
            (0.0, f64::NAN, Outside::Longitude),
            (0.0, f64::NEG_INFINITY, Outside::Longitude),
        ] {
            assert_eq!(
                Cell::of(latitude, longitude),
                Err(outside),
                "{latitude} {longitude}"
            );
        }
        assert_eq!(Outside::Latitude.word(), "latitude");
        assert_eq!(Outside::Longitude.word(), "longitude");
        assert_eq!(
            Outside::Longitude.to_string(),
            "the longitude is no number of degrees from -180 to 180"
        );
    }

    #[test]
    fn a_column_widens_with_the_latitude_up_to_its_cap() {
        assert_eq!(width(0), 1);
        // 60 degrees: 1/cos is two, within a rounding.
        assert_eq!(width(3_000), 2);
        assert_eq!(width(2_996), 2);
        assert_eq!(width(3_001), 3);
        assert_eq!(width(4_467), 87);
        // 89.36 degrees: 1/cos is 89.53, the cap reached.
        assert_eq!(width(4_468), WIDEST);
        // 89.38 degrees: 1/cos is 92.4, held to the cap.
        assert_eq!(width(4_469), WIDEST);
        assert_eq!(width(4_500), WIDEST);
        assert_eq!(width(-4_500), WIDEST);
    }

    #[test]
    fn the_antimeridian_is_one_meridian_and_no_centre_lies_beyond_it() {
        assert_eq!(Cell::of(0.0, 180.0), Cell::of(0.0, -180.0));
        assert_eq!(
            Cell::of(0.0, 180.0).expect("a cell").query(),
            "lat=0&lon=-180"
        );
        // Nearer -180 than 179.98.
        assert_eq!(
            Cell::of(0.0, 179.995).expect("a cell").query(),
            "lat=0&lon=-180"
        );
        assert_eq!(
            Cell::of(0.0, 179.985).expect("a cell").query(),
            "lat=0&lon=179.98"
        );
        // Seven rows wide at 81.7 degrees: the last column is at 179.9 and
        // the first at -179.9, 0.2 apart across the antimeridian.
        let north = Cell::of(81.7, 179.99).expect("a cell");
        assert_eq!(north.width_hundredths(), 14);
        assert_eq!(north.query(), "lat=81.7&lon=179.9");
        assert_eq!(
            Cell::of(81.7, -179.99).expect("a cell").query(),
            "lat=81.7&lon=-179.9"
        );
        // 180 is as near both: the first.
        assert_eq!(
            Cell::of(81.7, 180.0).expect("a cell").query(),
            "lat=81.7&lon=-179.9"
        );
        // A pole is one row, its columns 1.8 degrees wide.
        assert_eq!(
            Cell::of(90.0, 179.5).expect("a cell").query(),
            "lat=90&lon=-180"
        );
        assert_eq!(
            Cell::of(90.0, 178.0).expect("a cell").query(),
            "lat=90&lon=178.2"
        );
    }

    /// The distance between two longitudes on the circle, in degrees.
    fn around(one: f64, other: f64) -> f64 {
        let apart = (one - other).rem_euclid(360.0);
        apart.min(360.0 - apart)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_position_lies_in_its_cell_whose_centre_has_two_decimals_at_most(
            latitude in floats::within(-90.0_f64..=90.0),
            longitude in floats::within(-180.0_f64..=180.0),
        ) {
            let cell = Cell::of(latitude, longitude).expect("a cell");
            // The centre is a hundredth's multiple, written so.
            for (coordinate, text) in [
                ("lat", super::written(cell.latitude_hundredths())),
                ("lon", super::written(cell.longitude_hundredths())),
            ] {
                let decimals = text.split_once('.').map_or(0, |(_, part)| part.len());
                prop_assert!(decimals <= 2, "{coordinate}={text}");
            }
            prop_assert!(cell.query().starts_with("lat="));
            // Within half a row of its latitude; within a column of its
            // longitude on the circle, and half of one away from the
            // antimeridian's two columns.
            prop_assert!((cell.latitude() - latitude).abs() <= 0.01 + 1e-9);
            prop_assert!((-180.0..=180.0).contains(&cell.longitude()));
            let width = f64::from(u32::try_from(cell.width_hundredths()).expect("a width")) / 100.0;
            let apart = around(cell.longitude(), longitude);
            prop_assert!(apart <= width + 1e-9, "{apart} {width}");
            if longitude.abs() < 180.0 - 2.0 * width {
                prop_assert!(apart <= width / 2.0 + 1e-9, "{apart} {width}");
            }
        }

        #[test]
        fn a_cell_is_centred_at_its_centre_alone(
            latitude in floats::within(-90.0_f64..=90.0),
            longitude in floats::within(-180.0_f64..=180.0),
        ) {
            let cell = Cell::of(latitude, longitude).expect("a cell");
            prop_assert_eq!(Cell::centred_at(cell.latitude(), cell.longitude()), Some(cell));
            prop_assert_eq!(Cell::centred_at(cell.latitude() + 0.001, cell.longitude()), None);
            prop_assert_eq!(Cell::centred_at(cell.latitude(), cell.longitude() + 0.001), None);
        }

        #[test]
        fn a_cell_is_its_centre_s_cell(
            latitude in floats::within(-90.0_f64..=90.0),
            longitude in floats::within(-180.0_f64..=180.0),
        ) {
            let cell = Cell::of(latitude, longitude).expect("a cell");
            prop_assert_eq!(Cell::of(cell.latitude(), cell.longitude()), Ok(cell));
        }

        #[test]
        fn a_cell_is_about_two_kilometres_wide_at_every_latitude_below_the_cap(
            latitude in floats::within(-89.36_f64..=89.36),
            longitude in floats::within(-180.0_f64..=180.0),
        ) {
            let cell = Cell::of(latitude, longitude).expect("a cell");
            let width = f64::from(u32::try_from(cell.width_hundredths()).expect("a width")) / 100.0;
            let metres = width * cell.latitude().to_radians().cos() * METRES_PER_DEGREE;
            prop_assert!((2_200.0..4_500.0).contains(&metres), "{metres} at {latitude}");
            let high = 0.02 * METRES_PER_DEGREE;
            prop_assert!((2_200.0..2_300.0).contains(&high));
        }
    }
}
