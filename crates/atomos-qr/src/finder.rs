// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `detect` by WanzenBug, under the MIT licence, and
// quirc's `identify.c` by Daniel Beer, under the ISC licence, whose notices
// are in this crate's ATTRIBUTION.md: the scan and the corners are theirs.
// The bound on how many are found, as quirc keeps it, the products in 64
// bits and a centre held inside the image are atomos's own.

//! The finder patterns of an image (ISO/IEC 18004:2015 section 6.3.3):
//! the three squares in a symbol's corners, a dark ring around a dark
//! stone, which a row crosses as dark, light, dark, light, dark in the
//! ratio 1:1:3:1:1 at any angle.

use crate::geometry::{Homography, Point};
use crate::raster::{Pixel, Raster, Span, SpanVisitor};

/// The most finder patterns looked for in one image, as quirc bounds
/// them: three to a symbol, and the grouping of them costs the cube of
/// their number at worst.
pub(crate) const MOST: usize = 32;

/// A finder pattern found.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct FinderPattern {
    /// The four corners of its ring, clockwise.
    pub(crate) corners: [Point; 4],
    /// Its centre.
    pub(crate) centre: Point,
    /// The homography from its seven modules a side to the image.
    pub(crate) homography: Homography,
}

impl FinderPattern {
    /// The pattern of the ring's `corners` in an image of `width` by
    /// `height` pixels, where they make a quadrilateral and its centre is
    /// in the image.
    pub(crate) fn of_corners(corners: [Point; 4], width: usize, height: usize) -> Option<Self> {
        let homography = Homography::fitted(&corners, 7.0, 7.0)?;
        let centre = homography.image_of(3.5, 3.5)?;
        centre.pixel(width, height)?;
        Some(Self {
            corners,
            centre,
            homography,
        })
    }
}

/// The finder patterns of `raster`, in the order a scan of its rows meets
/// them, at most [`MOST`]. Each pattern's ring is painted
/// [`Pixel::Finder`], so that no row finds it again.
pub(crate) fn located(raster: &mut Raster) -> Vec<FinderPattern> {
    let mut found = Vec::new();
    for y in 0..raster.height() {
        let mut scanner = RunScanner::new(raster.pixel(0, y));
        // One pixel past the row, white, ends a pattern at the image's
        // right edge.
        for x in 1..=raster.width() {
            let Some(crossing) = scanner.advance(raster.pixel(x, y)) else {
                continue;
            };
            if found.len() < MOST
                && is_finder(raster, crossing, y)
                && let Some(pattern) = ringed(raster, crossing, y)
            {
                found.push(pattern);
            }
        }
    }
    found
}

/// Where a row crosses a candidate: the first pixels of its three dark
/// runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Crossing {
    /// The first pixel of the ring's left side.
    left: usize,
    /// The first pixel of the stone.
    stone: usize,
    /// The first pixel of the ring's right side.
    right: usize,
}

/// The runs of one row, as a scan meets its pixels: it says a crossing
/// where the last five runs, dark to dark, have the lengths of a finder
/// pattern's 1:1:3:1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunScanner {
    /// The lengths of the last five runs ended, oldest first.
    runs: [usize; 5],
    /// The pixel of the run going on.
    last: Pixel,
    /// The length of the run going on.
    length: usize,
    /// How many runs ended.
    ended: usize,
    /// The place of the pixel last handed in.
    place: usize,
}

impl RunScanner {
    /// A scan of a row whose first pixel is `first`.
    fn new(first: Pixel) -> Self {
        Self {
            runs: [0; 5],
            last: first,
            length: 1,
            ended: 0,
            place: 0,
        }
    }

    /// The scan's next pixel: a crossing where it ends a run that
    /// completes the ratio.
    fn advance(&mut self, pixel: Pixel) -> Option<Crossing> {
        self.place += 1;
        if pixel == self.last {
            self.length += 1;
            return None;
        }
        self.last = pixel;
        self.runs.rotate_left(1);
        self.runs[4] = self.length;
        self.length = 1;
        self.ended += 1;
        if !self.completes_ratio() {
            return None;
        }
        let [first, second, stone, fourth, last] = self.runs;
        Some(Crossing {
            left: self
                .place
                .checked_sub(first + second + stone + fourth + last)?,
            stone: self.place.checked_sub(stone + fourth + last)?,
            right: self.place.checked_sub(last)?,
        })
    }

    /// Whether the five runs ended, dark to dark, have the lengths 1:1:3:1:1
    /// of a module's estimate, each within three quarters of a module.
    fn completes_ratio(&self) -> bool {
        if self.last != Pixel::White || self.ended < 5 {
            return false;
        }
        let [first, second, stone, fourth, last] = self.runs;
        let module = (first + second + fourth + last) / 4;
        let slack = module * 3 / 4;
        [(first, 1), (second, 1), (stone, 3), (fourth, 1), (last, 1)]
            .into_iter()
            .all(|(run, modules)| {
                run + slack >= modules * module && run <= modules * module + slack
            })
    }
}

/// Whether the crossing is a finder pattern not found yet: its ring one
/// unclaimed region the row meets on both sides, its stone another, and
/// the stone between a tenth and seven tenths of the ring -- a stone of
/// nine modules to a ring of twenty-four is three eighths.
fn is_finder(raster: &mut Raster, crossing: Crossing, y: usize) -> bool {
    let (Some(ring), Some(stone)) = (
        raster.region(crossing.right, y),
        raster.region(crossing.stone, y),
    ) else {
        return false;
    };
    if raster.pixel(crossing.left, y) != raster.pixel(crossing.right, y)
        || ring.number == stone.number
    {
        return false;
    }
    let ratio = stone.pixels.saturating_mul(100) / ring.pixels.max(1);
    10 < ratio && ratio < 70
}

/// The finder pattern whose ring the crossing's right side is in: the
/// ring's corners found -- the pixel farthest from the crossing first,
/// then the farthest each way along and across the line to it -- and
/// painted [`Pixel::Finder`]. `None` where the corners make no
/// quadrilateral.
fn ringed(raster: &mut Raster, crossing: Crossing, y: usize) -> Option<FinderPattern> {
    let start = Point::of_pixel(crossing.right, y);
    let first = raster.repainted(crossing.right, y, Pixel::Scratch, Farthest::from(start));
    let corners = raster.repainted(
        crossing.right,
        y,
        Pixel::Finder,
        Extremes::new(start, first.best),
    );
    FinderPattern::of_corners(corners.best, raster.width(), raster.height())
}

/// The pixel of an area farthest from a point.
#[derive(Debug, Clone, Copy)]
struct Farthest {
    /// The point.
    from: Point,
    /// The farthest pixel yet.
    best: Point,
    /// Its squared distance, minus one before any.
    distance: i64,
}

impl Farthest {
    /// The search from `from`.
    fn from(from: Point) -> Self {
        Self {
            from,
            best: from,
            distance: -1,
        }
    }
}

impl SpanVisitor for Farthest {
    fn visit(&mut self, span: Span) {
        for x in [span.left, span.right] {
            let point = Point::of_pixel(x, span.y);
            let (from_x, from_y) = self.from.wide();
            let (x, y) = point.wide();
            let distance = (x - from_x) * (x - from_x) + (y - from_y) * (y - from_y);
            if distance > self.distance {
                self.distance = distance;
                self.best = point;
            }
        }
    }
}

/// The four corners of an area, given a pixel inside it and one corner:
/// the farthest pixels along the line from the one to the other, across
/// it, against it, and across it the other way.
#[derive(Debug, Clone, Copy)]
struct Extremes {
    /// The direction from the inside pixel to the corner.
    direction: (i64, i64),
    /// The farthest pixel each way yet.
    best: [Point; 4],
    /// The farthest each way yet.
    scores: [i64; 4],
}

impl Extremes {
    /// The search from `inside`, towards `corner`.
    fn new(inside: Point, corner: Point) -> Self {
        let (x, y) = inside.wide();
        let (corner_x, corner_y) = corner.wide();
        let direction = (corner_x - x, corner_y - y);
        Self {
            direction,
            best: [inside; 4],
            scores: Self::scores(direction, (x, y)),
        }
    }

    /// How far `(x, y)` lies along the direction, across it, against it and
    /// across it the other way.
    fn scores(direction: (i64, i64), (x, y): (i64, i64)) -> [i64; 4] {
        let along = x * direction.0 + y * direction.1;
        let across = -x * direction.1 + y * direction.0;
        [along, across, -along, -across]
    }
}

impl SpanVisitor for Extremes {
    fn visit(&mut self, span: Span) {
        for x in [span.left, span.right] {
            let point = Point::of_pixel(x, span.y);
            let scores = Self::scores(self.direction, point.wide());
            for ((score, best), candidate) in self.scores.iter_mut().zip(&mut self.best).zip(scores)
            {
                if candidate > *score {
                    *score = candidate;
                    *best = point;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Crossing, Extremes, Farthest, FinderPattern, MOST, RunScanner, located};
    use crate::geometry::Point;
    use crate::raster::{Pixel, Raster};

    /// The crossings a scan of `row` says, by the place of the pixel that
    /// ended each; `1` dark, `0` light.
    fn crossings(row: &[u8]) -> Vec<(usize, Crossing)> {
        let pixel = |value: u8| {
            if value == 1 {
                Pixel::Black
            } else {
                Pixel::White
            }
        };
        let mut scanner = RunScanner::new(pixel(row[0]));
        row.iter()
            .enumerate()
            .skip(1)
            .filter_map(|(place, value)| {
                scanner
                    .advance(pixel(*value))
                    .map(|crossing| (place, crossing))
            })
            .collect()
    }

    /// A raster drawn as text: `#` black.
    fn drawn(rows: &[&str]) -> Raster {
        Raster::new(rows[0].len(), rows.len(), |x, y| {
            rows[y].as_bytes()[x] == b'#'
        })
    }

    /// A finder pattern of `module` pixels a module with its top left corner
    /// at `(left, top)`, drawn into `rows`.
    fn draw_finder(rows: &mut [Vec<u8>], left: usize, top: usize, module: usize) {
        for y in 0..7 * module {
            for x in 0..7 * module {
                let (row, column) = (y / module, x / module);
                let ring = row == 0 || row == 6 || column == 0 || column == 6;
                let stone = (2..=4).contains(&row) && (2..=4).contains(&column);
                rows[top + y][left + x] = if ring || stone { b'#' } else { b'.' };
            }
        }
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_row_crossing_one_to_one_to_three_to_one_to_one_is_said_at_its_end() {
        let found = crossings(&[0, 1, 0, 1, 1, 1, 0, 1, 0]);
        assert_eq!(
            found,
            [(
                8,
                Crossing {
                    left: 1,
                    stone: 3,
                    right: 7
                }
            )]
        );
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_crossing_at_the_row_s_start_and_two_in_a_row_are_said() {
        let found = crossings(&[1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0]);
        assert_eq!(
            found,
            [
                (
                    7,
                    Crossing {
                        left: 0,
                        stone: 2,
                        right: 6
                    }
                ),
                (
                    13,
                    Crossing {
                        left: 6,
                        stone: 8,
                        right: 12
                    }
                )
            ]
        );
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn runs_within_three_quarters_of_a_module_still_cross() {
        // Runs of 3, 2, 6, 1 and 2 pixels: a module of two.
        let found = crossings(&[0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0]);
        assert_eq!(
            found,
            [(
                15,
                Crossing {
                    left: 1,
                    stone: 6,
                    right: 13
                }
            )]
        );
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn runs_out_of_ratio_or_too_few_do_not_cross() {
        assert!(
            crossings(&[0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1, 0]).is_empty(),
            "a stone of six modules"
        );
        assert!(crossings(&[1, 1, 1, 0, 1, 0]).is_empty(), "three runs");
        assert!(
            crossings(&[1, 0, 1, 1, 1, 0, 1, 1]).is_empty(),
            "a row that ends dark is ended by the caller"
        );
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_drawn_finder_pattern_is_found_with_its_corners_and_centre() {
        let mut rows = vec![vec![b'.'; 9]; 9];
        draw_finder(&mut rows, 1, 1, 1);
        let text: Vec<&str> = rows
            .iter()
            .map(|row| std::str::from_utf8(row).expect("ASCII"))
            .collect();
        let mut raster = drawn(&text);
        let found = located(&mut raster);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].centre, Point::new(4, 4));
        let mut corners = found[0].corners.to_vec();
        corners.sort_by_key(|point| (point.y, point.x));
        assert_eq!(
            corners,
            [
                Point::new(1, 1),
                Point::new(7, 1),
                Point::new(1, 7),
                Point::new(7, 7)
            ]
        );
        assert_eq!(raster.pixel(1, 1), Pixel::Finder, "its ring is claimed");
        assert!(
            matches!(raster.pixel(4, 4), Pixel::Region(_)),
            "its stone is a region"
        );
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_finder_pattern_at_the_image_s_right_edge_is_found() {
        let mut rows = vec![vec![b'.'; 8]; 7];
        draw_finder(&mut rows, 1, 0, 1);
        let text: Vec<&str> = rows
            .iter()
            .map(|row| std::str::from_utf8(row).expect("ASCII"))
            .collect();
        assert_eq!(located(&mut drawn(&text)).len(), 1);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_stone_joined_to_its_ring_is_no_finder() {
        let joined = drawn(&[
            ".........",
            ".#######.",
            ".#.....#.",
            ".#.###.#.",
            ".#.#####.",
            ".#.###.#.",
            ".#.....#.",
            ".#######.",
            ".........",
        ]);
        assert_eq!(located(&mut joined.clone()), []);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_stone_out_of_proportion_to_its_ring_is_no_finder() {
        // A ring with a tail of 81 pixels: a stone of nine is less than a
        // tenth of it.
        let mut rows = vec![vec![b'.'; 90]; 9];
        draw_finder(&mut rows, 1, 1, 1);
        for place in &mut rows[1][8..89] {
            *place = b'#';
        }
        let text: Vec<&str> = rows
            .iter()
            .map(|row| std::str::from_utf8(row).expect("ASCII"))
            .collect();
        assert_eq!(located(&mut drawn(&text)), []);
        // A ring of eleven pixels, open below, around a stone of nine:
        // more than seven tenths of it.
        let open = drawn(&[
            ".#######.",
            ".#.....#.",
            ".#.###.#.",
            "...###...",
            "...###...",
            ".........",
        ]);
        assert_eq!(located(&mut open.clone()), []);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_left_side_that_is_another_region_is_no_finder() {
        // The row crosses 1:1:3:1:1, but the left run is a region of its
        // own, not the ring's side.
        let raster = drawn(&[".#.###.#.", "...###.#.", ".......#.", ".#######."]);
        assert_eq!(located(&mut raster.clone()), []);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn no_more_than_the_most_finder_patterns_are_found() {
        let (across, down) = (6, 6);
        let mut rows = vec![vec![b'.'; across * 8 + 1]; down * 8 + 1];
        for row in 0..down {
            for column in 0..across {
                draw_finder(&mut rows, column * 8 + 1, row * 8 + 1, 1);
            }
        }
        let text: Vec<&str> = rows
            .iter()
            .map(|row| std::str::from_utf8(row).expect("ASCII"))
            .collect();
        assert_eq!(located(&mut drawn(&text)).len(), MOST);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn corners_whose_centre_falls_outside_the_image_make_no_pattern() {
        let corners = [
            Point::new(0, 0),
            Point::new(10, 0),
            Point::new(10, 10),
            Point::new(0, 10),
        ];
        assert!(FinderPattern::of_corners(corners, 20, 20).is_some());
        assert!(FinderPattern::of_corners(corners, 4, 4).is_none());
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_farthest_and_the_extreme_pixels_of_a_cup_are_its_corners() {
        let mut cup = drawn(&["#.#", "#.#", "###"]);
        let farthest = cup.repainted(0, 0, Pixel::Scratch, Farthest::from(Point::new(0, 0)));
        assert_eq!(farthest.best, Point::new(2, 2));
        let extremes = cup.repainted(
            0,
            0,
            Pixel::Finder,
            Extremes::new(Point::new(0, 0), Point::new(2, 2)),
        );
        assert_eq!(
            extremes.best,
            [
                Point::new(2, 2),
                Point::new(0, 2),
                Point::new(0, 0),
                Point::new(2, 0)
            ]
        );
    }
}
