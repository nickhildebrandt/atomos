// SPDX-License-Identifier: Apache-2.0

//! An approximate position: the true one moved by a secret offset and
//! snapped to a grid, as Android's `LocationFudger` makes the position an
//! application with only the coarse permission sees.
//!
//! **Why both.** A grid alone gives away the true position to anyone who
//! watches it cross a cell's edge; noise alone is averaged away over many
//! answers. Android's answer, taken here but for the grid's geometry
//! ([`coarsened`] says why): an offset drawn from a
//! normal distribution whose standard deviation is a quarter of the grid,
//! changed by only 3 % of itself each hour -- a first-order autoregressive
//! process, `x' = sqrt(1 - c^2) x + c z` -- so that the answers of a day
//! share almost one offset and their average is no closer than one of
//! them; then the moved position is snapped to the grid, so that a small
//! movement of the offset rarely moves the answer at all.
//!
//! **One offset for the machine, kept.** The offset is one for every
//! application, as Android's is, so that two applications that pool their
//! answers learn nothing a single one does not; and it is kept on the disk
//! with the hour it was last moved ([`Offset::read`], [`Offset::written`]).
//! A service that exits when nobody asks would otherwise draw a fresh
//! offset at each start, and an application that waits for each restart
//! would average independent offsets away -- the attack the slow drift
//! exists to stop. Hours that passed while nobody asked are caught up at
//! once ([`Offset::at`]): `k` steps of the process are one step with the
//! weight `sqrt(1 - c^2)^k`, exactly.
//!
//! **The radius said is honest.** The answer's radius covers the snapped
//! cell to its farthest corner and three standard deviations of the offset
//! on each axis, beside the source's own radius: the true place is inside
//! it but for the rare offset beyond three deviations.

use std::f64::consts::PI;

use crate::accuracy::Accuracy;
use crate::position::{EARTH_RADIUS, Position};

/// How much of itself the offset changes each hour (Android's
/// `CHANGE_PER_INTERVAL`, its interval an hour).
pub const CHANGE_PER_HOUR: f64 = 0.03;

/// The offset's standard deviation, as a share of the grid (Android's
/// `mStandardDeviationM`, a quarter of its accuracy).
pub const DEVIATION_PER_GRID: f64 = 0.25;

/// The grid a city's worth is snapped to, in metres: Android's default
/// coarse accuracy.
pub const CITY_GRID: f64 = 2_000.0;

/// The grid a country's worth is snapped to, in metres: an application that
/// asks for the country gets no more than a region of this size.
pub const COUNTRY_GRID: f64 = 20_000.0;

/// How many standard deviations of the offset the radius said covers.
const COVERED_DEVIATIONS: f64 = 3.0;

/// The metres in a degree of latitude, on the sphere distances are measured
/// on.
const METRES_PER_DEGREE: f64 = EARTH_RADIUS * PI / 180.0;

/// The metres from the equator to a pole along a meridian.
const QUARTER_MERIDIAN: f64 = 90.0 * METRES_PER_DEGREE;

/// The grid a level is snapped to, in metres, where it is coarsened at all:
/// the country's and the city's are; a finer level is what a precise grant
/// gets, as its source says it.
#[must_use]
pub fn grid(accuracy: Accuracy) -> Option<f64> {
    match accuracy {
        Accuracy::Country => Some(COUNTRY_GRID),
        Accuracy::City => Some(CITY_GRID),
        Accuracy::None | Accuracy::Neighbourhood | Accuracy::Street | Accuracy::Exact => None,
    }
}

/// The machine's secret offset: a draw of two standard normal numbers, one
/// north and one east, scaled by each grid's deviation when it is applied,
/// and the hour it was last moved.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Offset {
    north: f64,
    east: f64,
    hour: u64,
}

/// A kept offset that does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the kept offset's line {line} is not {expected}")]
pub struct Malformed {
    /// The line, from 1.
    pub line: usize,
    /// What it should have been.
    pub expected: &'static str,
}

/// The largest offset a kept file may hold on an axis, in standard
/// deviations: no draw of [`normal_pair`] exceeds 8.6.
const LARGEST_DRAW: f64 = 9.0;

impl Offset {
    /// A fresh offset at `hour` (hours since 1970), drawn from `entropy`.
    #[must_use]
    pub fn drawn(hour: u64, entropy: [u8; 16]) -> Self {
        let (north, east) = normal_pair(entropy);
        Self { north, east, hour }
    }

    /// The offset as it stands at `hour`: moved by every hour since it was
    /// last moved, each by [`CHANGE_PER_HOUR`] of a fresh draw from
    /// `entropy` -- one step for all of them, which is the same process. An
    /// hour before its own leaves it as it is: a clock set back neither
    /// redraws nor rewinds it.
    #[must_use]
    pub fn at(self, hour: u64, entropy: [u8; 16]) -> Self {
        let Some(steps) = hour.checked_sub(self.hour).filter(|steps| *steps > 0) else {
            return self;
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "beyond 2^53 hours the weight is zero either way"
        )]
        let kept = (1.0 - CHANGE_PER_HOUR * CHANGE_PER_HOUR)
            .sqrt()
            .powf(steps as f64);
        let fresh = (1.0 - kept * kept).sqrt();
        let (north, east) = normal_pair(entropy);
        Self {
            north: kept * self.north + fresh * north,
            east: kept * self.east + fresh * east,
            hour,
        }
    }

    /// The offset as it stands, said to stand at `hour` where that is
    /// later than its own: what is served where a move on to `hour` could
    /// not be kept, so that it is moved again from `hour` on, not at once.
    #[must_use]
    pub fn standing_at(self, hour: u64) -> Self {
        Self {
            hour: hour.max(self.hour),
            ..self
        }
    }

    /// Its draw north and east, in standard deviations.
    #[must_use]
    pub fn draw(&self) -> (f64, f64) {
        (self.north, self.east)
    }

    /// The hour it was last moved, in hours since 1970.
    #[must_use]
    pub fn hour(&self) -> u64 {
        self.hour
    }

    /// Read a kept offset: `north <number>`, `east <number>` and `hour
    /// <whole number>`, a line each, in that order.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first line that is not what it should be, a
    /// draw that is no finite number within what a draw can be among them.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut lines = text.lines();
        let mut draw = |line: usize, key: &str| {
            let expected = "a draw: north or east, then a number of deviations";
            lines
                .next()
                .and_then(|written| written.strip_prefix(key)?.strip_prefix(' ')?.parse().ok())
                .filter(|value: &f64| value.abs() <= LARGEST_DRAW)
                .ok_or(Malformed { line, expected })
        };
        let north = draw(1, "north")?;
        let east = draw(2, "east")?;
        let hour = lines
            .next()
            .and_then(|written| written.strip_prefix("hour ")?.parse().ok())
            .ok_or(Malformed {
                line: 3,
                expected: "hour, then a whole number of hours since 1970",
            })?;
        if lines.next().is_some() {
            return Err(Malformed {
                line: 4,
                expected: "the end of the file",
            });
        }
        Ok(Self { north, east, hour })
    }

    /// What [`Offset::read`] reads back as this offset: each number in the
    /// shortest form that reads back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "north {}\neast {}\nhour {}\n",
            self.north, self.east, self.hour
        )
    }
}

/// Two independent standard normal numbers from 16 bytes of entropy, by
/// the Box-Muller transform: each half a uniform number of 53 bits, the
/// first in (0, 1] so that its logarithm is finite.
fn normal_pair(entropy: [u8; 16]) -> (f64, f64) {
    // 2^53, the count of the doubles in [0, 1) a 53-bit word is spread over.
    const SPAN: f64 = 9_007_199_254_740_992.0;
    let [low, high] = [&entropy[..8], &entropy[8..]].map(|half| {
        let mut word = [0; 8];
        word.copy_from_slice(half);
        u64::from_le_bytes(word)
    });
    let unit = |word: u64| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "a 53-bit integer is exact in a double"
        )]
        let value = (word >> 11) as f64;
        value / SPAN
    };
    let first = unit(low) + 1.0 / SPAN;
    let second = unit(high);
    let radius = (-2.0 * first.ln()).sqrt();
    let angle = 2.0 * PI * second;
    (radius * angle.cos(), radius * angle.sin())
}

/// `position` as an application granted no more than a level of `grid`
/// metres sees it: moved by `offset`, snapped to the grid, and said to be
/// within a radius that covers both (the module's comment says why).
///
/// **The grid tiles the sphere.** Android snaps to multiples of the grid's
/// size in degrees, which divide neither the half circle of latitude nor
/// a parallel's full circle: a point snapped beyond a pole or beyond the
/// antimeridian is brought back onto no point of the grid, and the cells
/// beside the antimeridian are cut short. Here each quarter meridian holds
/// a whole number of rows and each row's parallel a whole number of
/// columns -- as many as fit with each at least the grid along its
/// meridian and along its row's parallel, as Android's are -- the rows
/// symmetric about the equator, the poles each a point of the grid, and
/// every row's columns counted from the prime meridian round to the
/// antimeridian and on, so that its last cell meets its first. The
/// columns are those of the snapped row, not of the moved latitude, which
/// they would otherwise tell.
///
/// **The offset is a step on the sphere**: north and east by its draw
/// together, along the great circle (the crate's own
/// `Position::travelled`), so that its length is the distance it moves
/// the place, at the poles as at the equator.
///
/// **The radius covers the cell exactly**: the distance from the grid's
/// point to its cell's farthest corner -- a corner on the equator's side
/// -- rather than a planar half-diagonal, beside three deviations on each
/// axis and the source's radius rounded up to the grid. The farthest point
/// of a cell is that corner. At a fixed latitude the great-circle distance
/// from the point at `phi0` grows with the difference of longitude, so the
/// farthest point lies on an edge of longitude, `dl` away. Along that edge
/// `cos d = A cos(phi - beta)` with `tan beta = tan phi0 / cos dl`: the
/// distance grows with the latitude's distance from `beta`. Every row but
/// a pole's holds at least four columns -- its parallel is at least
/// `2 pi R sin(h / R)` long, `h` the rows' height, which is at least the
/// grid and at most a quarter meridian, and `2 pi sin(x) / x >= 4` there
/// -- so `dl` is at most 45 degrees and `beta` lies on the pole's side
/// of `phi0`, as far or farther; the edge's end on the equator's side is
/// then the farther. A pole's cell is a cap, whose every point is as far
/// as its latitude says.
#[must_use]
pub fn coarsened(position: Position, grid: f64, offset: &Offset) -> Position {
    let deviation = grid * DEVIATION_PER_GRID;
    let moved = position.travelled(offset.north * deviation, offset.east * deviation);
    let rows = (QUARTER_MERIDIAN / grid).floor().max(1.0);
    let row = (moved.latitude() * rows / 90.0).round();
    // Adding zero turns the -0 a row just south of the equator rounds to
    // into 0: its sign would tell which half of the cell the moved place
    // is in.
    let latitude = row * 90.0 / rows + 0.0;
    let parallel = 360.0 * METRES_PER_DEGREE * latitude.to_radians().cos();
    let columns = (parallel / grid).floor().max(1.0);
    let half = (columns / 2.0).floor();
    // Brought into the columns' own range, so that a point rounded past
    // the antimeridian lands on the row's first column, -180 where the
    // count is even.
    let column = ((moved.longitude() * columns / 360.0).round() + half).rem_euclid(columns) - half;
    // Zero added for the same reason: a pole's one column is -0 for a
    // moved place at -180.
    let longitude = column * 360.0 / columns + 0.0;
    let corner = Position::held(
        latitude - latitude.signum() * 45.0 / rows,
        longitude + 180.0 / columns,
        1.0,
    );
    let point = Position::held(latitude, longitude, 1.0);
    // The source's radius rounded up to the grid: a finer one would tell
    // an application how good the source is, and each new lookup would be
    // a change to send it.
    let radius = (position.radius() / grid).ceil() * grid
        + point.distance(&corner)
        + COVERED_DEVIATIONS * deviation * 2.0_f64.sqrt();
    point.widened(radius)
}

#[cfg(test)]
mod tests {
    use super::{CITY_GRID, COUNTRY_GRID, Malformed, Offset, coarsened, grid, normal_pair};
    use crate::accuracy::Accuracy;
    use crate::position::Position;

    #[test]
    fn the_country_and_the_city_are_coarsened_and_nothing_finer() {
        assert_eq!(grid(Accuracy::Country), Some(COUNTRY_GRID));
        assert_eq!(grid(Accuracy::City), Some(CITY_GRID));
        for finer in [
            Accuracy::None,
            Accuracy::Neighbourhood,
            Accuracy::Street,
            Accuracy::Exact,
        ] {
            assert_eq!(grid(finer), None);
        }
    }

    #[test]
    fn a_kept_offset_reads_back_as_itself() {
        let offset = Offset::drawn(491_000, [7; 16]);
        assert_eq!(Offset::read(&offset.written()), Ok(offset));
        assert_eq!(offset.hour(), 491_000);
        let (north, east) = offset.draw();
        assert!(north.is_finite() && east.is_finite());
    }

    #[test]
    fn a_kept_offset_that_does_not_read_is_refused_at_its_line() {
        let refused = |text: &str| Offset::read(text).expect_err("refused").line;
        assert_eq!(refused(""), 1);
        assert_eq!(refused("north x\n"), 1);
        assert_eq!(refused("north 12\neast 0\nhour 1\n"), 1);
        assert_eq!(refused("north NaN\neast 0\nhour 1\n"), 1);
        assert_eq!(refused("north 1\n"), 2);
        assert_eq!(refused("north 1\neast -inf\nhour 1\n"), 2);
        assert_eq!(refused("north 1\neast 1\n"), 3);
        assert_eq!(refused("north 1\neast 1\nhour -1\n"), 3);
        assert_eq!(refused("north 1\neast 1\nhour 1\nmore\n"), 4);
        assert_eq!(
            Malformed {
                line: 3,
                expected: "x"
            }
            .to_string(),
            "the kept offset's line 3 is not x"
        );
    }

    #[test]
    fn an_offset_moves_only_forward_and_only_a_little_an_hour() {
        let offset = Offset::drawn(100, [1; 16]);
        assert_eq!(offset.at(100, [2; 16]), offset);
        assert_eq!(offset.at(99, [2; 16]), offset);
        let next = offset.at(101, [2; 16]);
        assert_eq!(next.hour(), 101);
        let (north, east) = offset.draw();
        let (moved_north, moved_east) = next.draw();
        // 3 % of a draw of at most 8.6 deviations, and the 0.045 % the old
        // value loses.
        assert!((moved_north - north).abs() < 0.3, "{north} {moved_north}");
        assert!((moved_east - east).abs() < 0.3, "{east} {moved_east}");
        // After years unasked, the offset is a fresh draw.
        let (north, east) = normal_pair([3; 16]);
        let later = offset.at(100 + 1_000_000, [3; 16]).draw();
        assert!((later.0 - north).abs() < 1e-9 && (later.1 - east).abs() < 1e-9);
    }

    #[test]
    fn the_box_muller_draws_are_finite_at_the_extremes() {
        for entropy in [[0; 16], [0xff; 16]] {
            let (north, east) = normal_pair(entropy);
            assert!(north.abs() < 8.6 && east.abs() < 8.6, "{north} {east}");
        }
    }

    #[test]
    fn a_coarsened_position_lies_on_the_grid_within_its_radius() {
        let offset = Offset::drawn(0, [9; 16]);
        let truth = Position::new(52.5200, 13.4050, 25.0).expect("Berlin");
        let coarse = coarsened(truth, CITY_GRID, &offset);
        // 5003 rows from the equator to a pole, each 2000.3 m high.
        let rows = (super::QUARTER_MERIDIAN / CITY_GRID).floor();
        assert_eq!(rows, 5_003.0);
        let cells = coarse.latitude() * rows / 90.0;
        assert!((cells - cells.round()).abs() < 1e-6, "{cells}");
        assert!(truth.distance(&coarse) <= coarse.radius());
        assert!(coarse.radius() > CITY_GRID);
        // The same position and offset give the same answer.
        assert_eq!(coarsened(truth, CITY_GRID, &offset), coarse);
    }

    #[test]
    fn no_offset_leaves_a_point_of_the_grid_where_it_is() {
        let still = Offset {
            north: 0.0,
            east: 0.0,
            hour: 0,
        };
        let coarse = coarsened(
            Position::new(52.52, 13.405, 25.0).expect("Berlin"),
            CITY_GRID,
            &Offset::drawn(0, [9; 16]),
        );
        let again = coarsened(coarse, CITY_GRID, &still);
        assert_eq!(
            (again.latitude(), again.longitude()),
            (coarse.latitude(), coarse.longitude())
        );
    }

    #[test]
    fn the_poles_and_the_antimeridian_stay_places() {
        let offset = Offset::drawn(0, [0xff; 16]);
        for (latitude, longitude) in [
            (90.0, 0.0),
            (-90.0, 179.99),
            (89.9999, -180.0),
            (0.0, 180.0),
        ] {
            let truth = Position::new(latitude, longitude, 1.0).expect("a place");
            let coarse = coarsened(truth, COUNTRY_GRID, &offset);
            assert!((-90.0..=90.0).contains(&coarse.latitude()));
            assert!((-180.0..180.0).contains(&coarse.longitude()));
        }
    }

    #[test]
    fn the_equator_s_row_says_no_side_of_the_equator() {
        let still = Offset {
            north: 0.0,
            east: 0.0,
            hour: 0,
        };
        for (latitude, longitude) in [(-0.001, -0.001), (0.001, 0.001), (-0.0, -0.0)] {
            let truth = Position::new(latitude, longitude, 1.0).expect("a place");
            let coarse = coarsened(truth, CITY_GRID, &still);
            assert_eq!(coarse.latitude().to_bits(), 0.0_f64.to_bits(), "{latitude}");
            assert_eq!(
                coarse.longitude().to_bits(),
                0.0_f64.to_bits(),
                "{longitude}"
            );
        }
    }

    #[test]
    fn a_pole_is_one_point_of_the_grid_and_its_cell_a_cap() {
        let still = Offset {
            north: 0.0,
            east: 0.0,
            hour: 0,
        };
        for longitude in [-180.0, -37.5, 0.0, 120.0, 180.0] {
            let pole = Position::new(-90.0, longitude, 1.0).expect("the south pole");
            let coarse = coarsened(pole, CITY_GRID, &still);
            assert_eq!(coarse.latitude(), -90.0);
            assert_eq!(
                coarse.longitude().to_bits(),
                0.0_f64.to_bits(),
                "{longitude}"
            );
            // The cap's reach is half a row, 1000.2 m; the radius the
            // rounded source, that reach and three deviations each way.
            let reach = coarse.radius() - CITY_GRID - 3.0 * 500.0 * 2.0_f64.sqrt();
            assert!((reach - 1_000.15).abs() < 0.1, "{reach}");
        }
    }
}
