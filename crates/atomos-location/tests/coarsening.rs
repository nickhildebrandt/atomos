// SPDX-License-Identifier: Apache-2.0

//! The approximate position against its attacks: it lies on its grid and
//! within the radius it says, and an application that averages what it is
//! given over a day -- or across every restart of the service -- comes no
//! closer than a single answer does.

use atomos_location::coarsening::{CITY_GRID, COUNTRY_GRID, Offset, coarsened};
use atomos_location::position::Position;
use proptest::prelude::{prop_assert, proptest};

/// The metres in a degree of latitude, on the sphere the crate measures on.
const METRES_PER_DEGREE: f64 =
    atomos_location::position::EARTH_RADIUS * std::f64::consts::PI / 180.0;

/// `SplitMix64`: a reproducible stream of entropy for the simulations, so a
/// failure is the same failure on every run.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn entropy(&mut self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.next().to_le_bytes());
        bytes[8..].copy_from_slice(&self.next().to_le_bytes());
        bytes
    }

    /// A number in [0, 1).
    fn unit(&mut self) -> f64 {
        #[expect(clippy::cast_precision_loss, reason = "53 bits are exact")]
        let value = (self.next() >> 11) as f64;
        value / 9_007_199_254_740_992.0
    }
}

proptest! {
    #[test]
    fn a_coarsened_position_lies_on_its_grid(
        latitude in -80.0_f64..80.0,
        longitude in -180.0_f64..180.0,
        entropy in proptest::array::uniform16(proptest::num::u8::ANY),
        city in proptest::bool::ANY,
    ) {
        let grid = if city { CITY_GRID } else { COUNTRY_GRID };
        let truth = Position::new(latitude, longitude, 10.0).expect("a place");
        let coarse = coarsened(truth, grid, &Offset::drawn(0, entropy));
        let cells = coarse.latitude() * METRES_PER_DEGREE / grid;
        prop_assert!((cells - cells.round()).abs() < 1e-6, "{cells}");
        let step = grid / (METRES_PER_DEGREE * coarse.latitude().to_radians().cos());
        let cells = coarse.longitude() / step;
        prop_assert!(
            (cells - cells.round()).abs() < 1e-6 || (coarse.longitude() + 180.0).abs() < 1e-9,
            "{cells}"
        );
        prop_assert!(coarse.radius() >= grid);
    }

    #[test]
    fn the_radius_said_covers_the_truth_for_offsets_within_three_deviations(
        latitude in -75.0_f64..75.0,
        longitude in -179.0_f64..179.0,
        entropy in proptest::array::uniform16(proptest::num::u8::ANY),
    ) {
        let offset = Offset::drawn(0, entropy);
        let (north, east) = offset.draw();
        if north.abs() <= 3.0 && east.abs() <= 3.0 {
            let truth = Position::new(latitude, longitude, 10.0).expect("a place");
            let coarse = coarsened(truth, CITY_GRID, &offset);
            // The grid's metres are measured on the sphere's degrees; the
            // haversine distance agrees to a thousandth.
            prop_assert!(truth.distance(&coarse) <= coarse.radius() * 1.001);
        }
    }

    #[test]
    fn the_same_position_and_offset_give_the_same_answer(
        latitude in -90.0_f64..=90.0,
        longitude in -180.0_f64..=180.0,
        entropy in proptest::array::uniform16(proptest::num::u8::ANY),
    ) {
        let truth = Position::new(latitude, longitude, 10.0).expect("a place");
        let offset = Offset::drawn(0, entropy);
        prop_assert!(coarsened(truth, CITY_GRID, &offset) == coarsened(truth, CITY_GRID, &offset));
        let kept = Offset::read(&offset.written()).expect("kept");
        prop_assert!(kept == offset);
    }
}

/// The mean distance, over many places, between the truth and the average
/// of the answers an application collects in a day, asking every minute,
/// with the service restarting -- and its offset read back -- every hour.
fn averaged_error(grid: f64, stream: &mut Stream) -> f64 {
    let places = 200;
    let mut total = 0.0;
    for _ in 0..places {
        let truth = Position::new(48.0 + stream.unit() * 6.0, 6.0 + stream.unit() * 9.0, 10.0)
            .expect("a place");
        let mut offset = Offset::drawn(0, stream.entropy());
        let (mut latitude, mut longitude) = (0.0, 0.0);
        for minute in 0..1_440_u64 {
            if minute % 60 == 0 {
                offset = Offset::read(&offset.written())
                    .expect("kept")
                    .at(minute / 60, stream.entropy());
            }
            let answer = coarsened(truth, grid, &offset);
            latitude += answer.latitude();
            longitude += answer.longitude();
        }
        let average =
            Position::new(latitude / 1_440.0, longitude / 1_440.0, 1.0).expect("an average");
        total += truth.distance(&average);
    }
    total / f64::from(places)
}

#[test]
fn a_day_of_answers_averaged_is_no_closer_than_a_quarter_grid() {
    let mut stream = Stream(0x5eed);
    let distance = averaged_error(CITY_GRID, &mut stream);
    // A single answer is about half a grid off; a day's average of 1440
    // answers with fresh noise each would be some 15 m off. The slow offset
    // and the grid keep it at the single answer's distance.
    assert!(distance > CITY_GRID * 0.25, "{distance} m");
    let distance = averaged_error(COUNTRY_GRID, &mut stream);
    assert!(distance > COUNTRY_GRID * 0.25, "{distance} m");
}
