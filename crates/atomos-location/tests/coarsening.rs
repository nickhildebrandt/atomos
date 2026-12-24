// SPDX-License-Identifier: Apache-2.0

//! The approximate position against its attacks: it lies on its grid and
//! within the radius it says, and an application that averages what it is
//! given over a day -- or across every restart of the service -- comes no
//! closer than a single answer does.

use atomos_location::coarsening::{CITY_GRID, COUNTRY_GRID, DEVIATION_PER_GRID, Offset, coarsened};
use atomos_location::position::{LARGEST_RADIUS, Position};
use atomos_testkit::floats;
use proptest::prelude::{Strategy, prop_assert, prop_assume, proptest};

/// The metres in a degree of latitude, on the sphere the crate measures on.
const METRES_PER_DEGREE: f64 =
    atomos_location::position::EARTH_RADIUS * std::f64::consts::PI / 180.0;

/// A position held to its grid, said independently of the crate: on one of
/// the whole number of rows -- each at least the grid high -- between the
/// equator and a pole, and on one of the whole number of columns -- each at
/// least the grid wide -- round its row's parallel, its longitude within
/// -180 (included) and 180 (excluded); and snapped again without an
/// offset, the same point.
fn held_to_its_grid(coarse: Position, grid: f64) -> Result<(), String> {
    let rows = (90.0 * METRES_PER_DEGREE / grid).floor().max(1.0);
    // A whole number but for the last bits of a product of its size.
    let row = coarse.latitude() * rows / 90.0;
    if (row - row.round()).abs() > 1e-12 * rows {
        return Err(format!("{coarse:?}: between rows, at {row}"));
    }
    let parallel = 360.0 * METRES_PER_DEGREE * coarse.latitude().to_radians().cos();
    let columns = (parallel / grid).floor().max(1.0);
    let column = coarse.longitude() * columns / 360.0;
    if (column - column.round()).abs() > 1e-12 * columns
        || !(-180.0..180.0).contains(&coarse.longitude())
    {
        return Err(format!(
            "{coarse:?}: between columns, at {column} of {columns}"
        ));
    }
    let still = Offset::read("north 0\neast 0\nhour 0\n").expect("no offset");
    let again = coarsened(coarse, grid, &still);
    if (again.latitude(), again.longitude()) != (coarse.latitude(), coarse.longitude()) {
        return Err(format!("{coarse:?}: snapped again to {again:?}"));
    }
    Ok(())
}

/// The radius said less the source's own, rounded up to the grid: what it
/// allows for the offset and the cell.
fn allowance(truth: Position, coarse: Position, grid: f64) -> f64 {
    coarse.radius() - (truth.radius() / grid).ceil() * grid
}

/// The truth's position is within the radius said, less the source's own
/// radius it carries, where the offset is within three deviations on each
/// axis; and beyond them no farther than the offset's excess: that
/// allowance less the three deviations' diagonal, plus the offset's own
/// length -- but for floating point's last bits. A radius held to half
/// the Earth's circumference covers every place.
fn covered(truth: Position, coarse: Position, grid: f64, offset: &Offset) -> Result<(), String> {
    let deviation = grid * DEVIATION_PER_GRID;
    let (north, east) = offset.draw();
    let allowed = 3.0 * deviation * 2.0_f64.sqrt();
    let mut bound = allowance(truth, coarse, grid);
    if north.abs() > 3.0 || east.abs() > 3.0 {
        bound += deviation * north.hypot(east) - allowed;
    }
    let distance = truth.distance(&coarse);
    if distance <= bound + 1e-3 || coarse.radius() >= LARGEST_RADIUS {
        Ok(())
    } else {
        Err(format!(
            "{truth:?} is {distance} m from {coarse:?}, beyond {bound} m"
        ))
    }
}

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

/// A grid among the levels' and any other from a metre to the Earth's
/// radius, each scale between drawn as often as the next.
fn any_grid() -> impl proptest::strategy::Strategy<Value = f64> {
    proptest::prop_oneof![
        proptest::strategy::Just(CITY_GRID),
        proptest::strategy::Just(COUNTRY_GRID),
        floats::within(0.0_f64..=atomos_location::position::EARTH_RADIUS.ln()).prop_map(f64::exp),
    ]
}

/// A latitude on the whole sphere, the poles and the equator drawn as
/// often as a band of them.
fn any_latitude() -> impl proptest::strategy::Strategy<Value = f64> {
    proptest::prop_oneof![
        proptest::strategy::Just(-90.0),
        proptest::strategy::Just(90.0),
        proptest::strategy::Just(0.0),
        floats::within(-90.0_f64..=90.0),
        floats::within(-90.0_f64..-89.0),
        floats::within(89.0_f64..=90.0),
    ]
}

/// A longitude on the whole circle, the antimeridian's two spellings and
/// its neighbourhood drawn as often as the rest.
fn any_longitude() -> impl proptest::strategy::Strategy<Value = f64> {
    proptest::prop_oneof![
        proptest::strategy::Just(-180.0),
        proptest::strategy::Just(180.0),
        floats::within(-180.0_f64..=180.0),
        floats::within(-180.0_f64..-179.0),
        floats::within(179.0_f64..=180.0),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_coarsened_position_lies_on_its_grid(
        latitude in any_latitude(),
        longitude in any_longitude(),
        entropy in proptest::array::uniform16(proptest::num::u8::ANY),
        grid in any_grid(),
    ) {
        let truth = Position::new(latitude, longitude, 10.0).expect("a place");
        let coarse = coarsened(truth, grid, &Offset::drawn(0, entropy));
        let held = held_to_its_grid(coarse, grid);
        prop_assert!(held.is_ok(), "{}", held.err().unwrap_or_default());
        prop_assert!(coarse.radius() >= grid.min(LARGEST_RADIUS));
    }

    #[test]
    fn the_radius_said_covers_the_truth_for_offsets_within_three_deviations(
        latitude in any_latitude(),
        longitude in any_longitude(),
        entropy in proptest::array::uniform16(proptest::num::u8::ANY),
        grid in any_grid(),
        radius in floats::within(1.0_f64..100_000.0),
    ) {
        let offset = Offset::drawn(0, entropy);
        let truth = Position::new(latitude, longitude, radius).expect("a place");
        let held = covered(truth, coarsened(truth, grid, &offset), grid, &offset);
        prop_assert!(held.is_ok(), "{}", held.err().unwrap_or_default());
    }

    #[test]
    fn no_place_in_a_cell_is_farther_than_the_radius_allows_and_its_corner_is_that_far(
        latitude in any_latitude(),
        longitude in any_longitude(),
        grid in any_grid(),
        within in (floats::within(-0.5_f64..=0.5), floats::within(-0.5_f64..=0.5)),
    ) {
        let still = Offset::read("north 0\neast 0\nhour 0\n").expect("no offset");
        let truth = Position::new(latitude, longitude, 1.0).expect("a place");
        let point = coarsened(truth, grid, &still);
        prop_assume!(point.radius() < LARGEST_RADIUS);
        let reach = allowance(truth, point, grid) - 3.0 * grid * DEVIATION_PER_GRID * 2.0_f64.sqrt();
        // The cell, said as the grid is: a row's height and a column's
        // width in degrees about the point.
        let rows = (90.0 * METRES_PER_DEGREE / grid).floor().max(1.0);
        let parallel = 360.0 * METRES_PER_DEGREE * point.latitude().to_radians().cos();
        let columns = (parallel / grid).floor().max(1.0);
        let place = |north: f64, east: f64| {
            let latitude = (point.latitude() + north * 90.0 / rows).clamp(-90.0, 90.0);
            let longitude = point.longitude() + east * 360.0 / columns;
            let longitude = if longitude >= 180.0 { longitude - 360.0 } else { longitude };
            let longitude = if longitude < -180.0 { longitude + 360.0 } else { longitude };
            Position::new(latitude, longitude, 1.0).expect("a place in the cell")
        };
        let inside = point.distance(&place(within.0, within.1));
        prop_assert!(inside <= reach + 1e-3, "{inside} beyond {reach}");
        let equatorward = if point.latitude() > 0.0 { -0.5 } else { 0.5 };
        let corner = point.distance(&place(equatorward, 0.5));
        prop_assert!((corner - reach).abs() < 1e-3, "{corner} against {reach}");
    }

    #[test]
    fn the_antimeridian_s_two_spellings_give_one_answer(
        latitude in any_latitude(),
        entropy in proptest::array::uniform16(proptest::num::u8::ANY),
        grid in any_grid(),
    ) {
        let offset = Offset::drawn(0, entropy);
        let east = Position::new(latitude, 180.0, 10.0).expect("a place");
        let west = Position::new(latitude, -180.0, 10.0).expect("a place");
        prop_assert!(coarsened(east, grid, &offset) == coarsened(west, grid, &offset));
    }

    #[test]
    fn the_same_position_and_offset_give_the_same_answer(
        latitude in floats::within(-90.0_f64..=90.0),
        longitude in floats::within(-180.0_f64..=180.0),
        entropy in proptest::array::uniform16(proptest::num::u8::ANY),
    ) {
        let truth = Position::new(latitude, longitude, 10.0).expect("a place");
        let offset = Offset::drawn(0, entropy);
        prop_assert!(coarsened(truth, CITY_GRID, &offset) == coarsened(truth, CITY_GRID, &offset));
        let kept = Offset::read(&offset.written()).expect("kept");
        prop_assert!(kept == offset);
    }
}

/// The two places the stage-2 property test found off their grid before
/// the grid tiled the sphere: each its shrunk input, proptest's seed beside
/// it, the country's grid. The point rounded past the antimeridian was
/// brought back onto no column: 255.8 and -1000.5 of the old steps.
#[test]
fn the_places_beside_the_antimeridian_found_off_their_grid_lie_on_it() {
    let mut entropy = [0; 16];
    entropy[7] = 1;
    for (latitude, longitude, last, seed) in [
        (
            -75.026_469_928_698_08,
            -179.631_297_810_295_45,
            133,
            "47f3d1a08a87a6da4a7db65effed78ebbd3cfb235195f2a77b566e1504d966aa",
        ),
        (
            0.0,
            179.967_214_527_900_86,
            0,
            "06263c94eeba4156e74f1bfe5b9555ce852c2383a430f813ce337092353acc89",
        ),
    ] {
        entropy[15] = last;
        let truth = Position::new(latitude, longitude, 10.0).expect("a place");
        let offset = Offset::drawn(0, entropy);
        let coarse = coarsened(truth, COUNTRY_GRID, &offset);
        assert_eq!(
            held_to_its_grid(coarse, COUNTRY_GRID),
            Ok(()),
            "seed {seed}"
        );
        assert_eq!(
            covered(truth, coarse, COUNTRY_GRID, &offset),
            Ok(()),
            "seed {seed}"
        );
    }
}

/// At the poles every column is one: a pole is a single point of the grid,
/// whatever longitude the truth or the offset gives it.
#[test]
fn a_place_moved_onto_a_pole_is_given_the_pole_itself() {
    let still = Offset::read("north 0\neast 0\nhour 0\n").expect("no offset");
    for grid in [CITY_GRID, COUNTRY_GRID] {
        for (latitude, longitude) in [(90.0, 180.0), (90.0, -63.0), (-90.0, 12.5)] {
            let truth = Position::new(latitude, longitude, 10.0).expect("a pole");
            let coarse = coarsened(truth, grid, &still);
            assert_eq!((coarse.latitude(), coarse.longitude()), (latitude, 0.0));
            assert_eq!(covered(truth, coarse, grid, &still), Ok(()));
        }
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
