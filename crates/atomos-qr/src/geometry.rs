// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `geometry` by WanzenBug, under the MIT licence, and
// quirc's `identify.c` by Daniel Beer, under the ISC licence, whose notices
// are in this crate's ATTRIBUTION.md: the transform's formulas are
// theirs; a point that maps to no place in 32 bits refused rather than
// asserted, and the products widened to 64 bits, are atomos's own.

//! The plane geometry of finding a symbol: points, the projective
//! transform a square of modules is seen through, the meeting of two lines
//! and the pixels along a line.

/// A place in the image, in pixels from its top left corner; it may lie
/// outside the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Point {
    /// Pixels to the right.
    pub(crate) x: i32,
    /// Pixels down.
    pub(crate) y: i32,
}

impl Point {
    /// The point `(x, y)`.
    pub(crate) fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }

    /// The point a pixel's place is. An image read has at most 2^15
    /// pixels a side, so every place of it fits in 32 bits; a place beyond
    /// them would be held to the largest.
    pub(crate) fn of_pixel(x: usize, y: usize) -> Self {
        Self::new(
            i32::try_from(x).unwrap_or(i32::MAX),
            i32::try_from(y).unwrap_or(i32::MAX),
        )
    }

    /// The pixel the point is, where it is inside an image of `width` by
    /// `height` pixels.
    pub(crate) fn pixel(self, width: usize, height: usize) -> Option<(usize, usize)> {
        let x = usize::try_from(self.x).ok().filter(|x| *x < width)?;
        let y = usize::try_from(self.y).ok().filter(|y| *y < height)?;
        Some((x, y))
    }

    /// The point's coordinates widened to 64 bits, for products that do
    /// not overflow.
    pub(crate) fn wide(self) -> (i64, i64) {
        (i64::from(self.x), i64::from(self.y))
    }
}

/// A projective transform of the plane, a homography: the map from a
/// square of modules, `u` across and `v` down, to the quadrilateral the
/// camera sees it as.
///
/// ```text
/// x = (c0 u + c1 v + c2) / (c6 u + c7 v + 1)
/// y = (c3 u + c4 v + c5) / (c6 u + c7 v + 1)
/// ```
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Homography(pub(crate) [f64; 8]);

impl Homography {
    /// The homography that takes the rectangle of `width` by `height`
    /// modules to the quadrilateral `corners`, its corners in the order
    /// (0, 0), (width, 0), (width, height), (0, height); `None` where the
    /// quadrilateral is degenerate or turns the other way.
    pub(crate) fn fitted(corners: &[Point; 4], width: f64, height: f64) -> Option<Self> {
        let [x0, y0, x1, y1, x2, y2, x3, y3] = [
            corners[0].x,
            corners[0].y,
            corners[1].x,
            corners[1].y,
            corners[2].x,
            corners[2].y,
            corners[3].x,
            corners[3].y,
        ]
        .map(f64::from);
        let width_denominator = width * (x2 * y3 - x3 * y2 + (x3 - x2) * y1 + x1 * (y2 - y3));
        let height_denominator = height * (x2 * y3 + x1 * (y2 - y3) - x3 * y2 + (x3 - x2) * y1);
        // The corners are whole numbers of 32 bits and the sides finite,
        // so neither denominator is ever not a number.
        if width_denominator < f64::EPSILON || height_denominator < f64::EPSILON {
            return None;
        }
        Some(Self([
            (x1 * (x2 * y3 - x3 * y2)
                + x0 * (-x2 * y3 + x3 * y2 + (x2 - x3) * y1)
                + x1 * (x3 - x2) * y0)
                / width_denominator,
            -(x0 * (x2 * y3 + x1 * (y2 - y3) - x2 * y1) - x1 * x3 * y2
                + x2 * x3 * y1
                + (x1 * x3 - x2 * x3) * y0)
                / height_denominator,
            x0,
            (y0 * (x1 * (y3 - y2) - x2 * y3 + x3 * y2)
                + y1 * (x2 * y3 - x3 * y2)
                + x0 * y1 * (y2 - y3))
                / width_denominator,
            (x0 * (y1 * y3 - y2 * y3) + x1 * y2 * y3 - x2 * y1 * y3
                + y0 * (x3 * y2 - x1 * y2 + (x2 - x3) * y1))
                / height_denominator,
            y0,
            (x1 * (y3 - y2) + x0 * (y2 - y3) + (x2 - x3) * y1 + (x3 - x2) * y0) / width_denominator,
            (-x2 * y3 + x1 * y3 + x3 * y2 + x0 * (y1 - y2) - x3 * y1 + (x2 - x1) * y0)
                / height_denominator,
        ]))
    }

    /// The image of the place `(u, v)`, rounded to a pixel; `None` where
    /// it is at infinity or beyond what 32 bits hold.
    pub(crate) fn image_of(&self, u: f64, v: f64) -> Option<Point> {
        let [c0, c1, c2, c3, c4, c5, c6, c7] = self.0;
        let denominator = c6 * u + c7 * v + 1.0;
        let x = ((c0 * u + c1 * v + c2) / denominator).round();
        let y = ((c3 * u + c4 * v + c5) / denominator).round();
        Some(Point::new(coordinate(x)?, coordinate(y)?))
    }

    /// The place `(u, v)` whose image `point` is: the inverse transform,
    /// infinite or not a number where the point has no preimage.
    pub(crate) fn preimage_of(&self, point: Point) -> (f64, f64) {
        let [c0, c1, c2, c3, c4, c5, c6, c7] = self.0;
        let (x, y) = (f64::from(point.x), f64::from(point.y));
        let denominator = -c0 * c7 * y + c1 * c6 * y + (c3 * c7 - c4 * c6) * x + c0 * c4 - c1 * c3;
        let u = -(c1 * (y - c5) - c2 * c7 * y + (c5 * c7 - c4) * x + c2 * c4) / denominator;
        let v = (c0 * (y - c5) - c2 * c6 * y + (c5 * c6 - c3) * x + c2 * c3) / denominator;
        (u, v)
    }
}

/// A rounded coordinate as 32 bits, where it is a number within them.
fn coordinate(value: f64) -> Option<i32> {
    // Not a number is in no range.
    if !(f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&value) {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a whole number within i32's range, held to it just above"
    )]
    let whole = value as i32;
    Some(whole)
}

/// Where the line through `p0` and `p1` meets the line through `q0` and
/// `q1`, rounded towards nought; `None` where they are parallel or meet
/// beyond what 32 bits hold.
#[expect(
    clippy::many_single_char_names,
    reason = "the letters of the linear system the comment below writes"
)]
pub(crate) fn intersection(p0: Point, p1: Point, q0: Point, q1: Point) -> Option<Point> {
    let (p0, p1, q0, q1) = (p0.wide(), p1.wide(), q0.wide(), q1.wide());
    // (a, b) is perpendicular to the line p, (c, d) to the line q;
    // `along_p` and `along_q` are their products with a point of each. The
    // meeting is the solution of [a b; c d] (x, y) = (along_p, along_q).
    let a = -(p1.1 - p0.1);
    let b = p1.0 - p0.0;
    let c = -(q1.1 - q0.1);
    let d = q1.0 - q0.0;
    let along_p = a.checked_mul(p1.0)?.checked_add(b.checked_mul(p1.1)?)?;
    let along_q = c.checked_mul(q1.0)?.checked_add(d.checked_mul(q1.1)?)?;
    let determinant = a.checked_mul(d)?.checked_sub(b.checked_mul(c)?)?;
    if determinant == 0 {
        return None;
    }
    let x = d
        .checked_mul(along_p)?
        .checked_sub(b.checked_mul(along_q)?)?
        .checked_div(determinant)?;
    let y = a
        .checked_mul(along_q)?
        .checked_sub(c.checked_mul(along_p)?)?
        .checked_div(determinant)?;
    Some(Point::new(i32::try_from(x).ok()?, i32::try_from(y).ok()?))
}

/// The pixels of the digital straight line from one point to another, both
/// ends included: Bresenham's algorithm, a step along the longer axis each
/// pixel and one along the shorter whenever the error reaches a step.
#[derive(Debug, Clone)]
pub(crate) struct DigitalLine {
    /// The pixel the next step returns.
    at: (i64, i64),
    /// Whether x is the longer axis.
    along_x: bool,
    /// The step along the longer axis, one or minus one.
    major_step: i64,
    /// The step along the shorter axis, one or minus one.
    minor_step: i64,
    /// The length along the longer axis.
    major: i64,
    /// The length along the shorter axis.
    minor: i64,
    /// The error accumulated towards the next step along the shorter axis.
    error: i64,
    /// The steps taken.
    taken: i64,
}

impl DigitalLine {
    /// The line from `from` to `to`.
    pub(crate) fn new(from: Point, to: Point) -> Self {
        let (from, to) = (from.wide(), to.wide());
        let (across, down) = (to.0 - from.0, to.1 - from.1);
        let along_x = across.abs() > down.abs();
        let (major, minor) = if along_x {
            (across, down)
        } else {
            (down, across)
        };
        Self {
            at: from,
            along_x,
            major_step: if major < 0 { -1 } else { 1 },
            minor_step: if minor < 0 { -1 } else { 1 },
            major: major.abs(),
            minor: minor.abs(),
            error: minor.abs(),
            taken: 0,
        }
    }
}

impl Iterator for DigitalLine {
    type Item = (i64, i64);

    fn next(&mut self) -> Option<(i64, i64)> {
        if self.taken > self.major {
            return None;
        }
        let pixel = self.at;
        let (major, minor) = if self.along_x {
            (&mut self.at.0, &mut self.at.1)
        } else {
            (&mut self.at.1, &mut self.at.0)
        };
        *major += self.major_step;
        self.error += self.minor;
        if self.error >= self.major {
            *minor += self.minor_step;
            self.error -= self.major;
        }
        self.taken += 1;
        Some(pixel)
    }
}

#[cfg(test)]
mod tests {
    use super::{DigitalLine, Homography, Point, coordinate, intersection};

    fn points(from: (i32, i32), to: (i32, i32)) -> Vec<(i64, i64)> {
        DigitalLine::new(Point::new(from.0, from.1), Point::new(to.0, to.1)).collect()
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_digital_line_follows_bresenham_along_x() {
        // The worked example of Bresenham's algorithm, (1, 1) to (11, 5).
        let expected = [
            (1, 1),
            (2, 1),
            (3, 2),
            (4, 2),
            (5, 3),
            (6, 3),
            (7, 3),
            (8, 4),
            (9, 4),
            (10, 5),
            (11, 5),
        ];
        assert_eq!(points((1, 1), (11, 5)), expected);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_digital_line_follows_bresenham_along_y_backwards() {
        let expected = [
            (5, 11),
            (5, 10),
            (4, 9),
            (4, 8),
            (3, 7),
            (3, 6),
            (3, 5),
            (2, 4),
            (2, 3),
            (1, 2),
            (1, 1),
        ];
        assert_eq!(points((5, 11), (1, 1)), expected);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_straight_line_keeps_its_other_coordinate() {
        let down = points((100, 100), (100, 103));
        assert_eq!(down, [(100, 100), (100, 101), (100, 102), (100, 103)]);
        let left = points((300, 100), (297, 100));
        assert_eq!(left, [(300, 100), (299, 100), (298, 100), (297, 100)]);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_line_of_one_point_is_that_point() {
        assert_eq!(points((37, 45), (37, 45)), [(37, 45)]);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn two_lines_meet_where_both_hold_in_any_order() {
        let (p0, p1) = (Point::new(0, 0), Point::new(0, 10));
        let (q0, q1) = (Point::new(1, 1), Point::new(10, -9));
        for (a, b, c, d) in [
            (p0, p1, q0, q1),
            (p0, p1, q1, q0),
            (p1, p0, q0, q1),
            (p1, p0, q1, q0),
        ] {
            assert_eq!(intersection(a, b, c, d), Some(Point::new(0, 2)));
        }
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn parallel_lines_do_not_meet() {
        let parallel = intersection(
            Point::new(0, 0),
            Point::new(0, 10),
            Point::new(1, 1),
            Point::new(1, -9),
        );
        assert_eq!(parallel, None);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn lines_meeting_beyond_32_bits_meet_nowhere() {
        // Nearly parallel lines over the whole range of 32 bits, which
        // meet about 4.6 * 10^18 pixels to the left.
        let far = intersection(
            Point::new(0, 0),
            Point::new(i32::MAX, 1),
            Point::new(0, 1),
            Point::new(i32::MAX - 1, 2),
        );
        assert_eq!(far, None);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_fitted_homography_takes_the_rectangle_s_corners_to_the_quadrilateral() {
        let corners = [
            Point::new(10, 20),
            Point::new(110, 30),
            Point::new(120, 140),
            Point::new(5, 120),
        ];
        let homography = Homography::fitted(&corners, 7.0, 7.0)
            .expect("a convex quadrilateral turning clockwise");
        assert_eq!(homography.image_of(0.0, 0.0), Some(corners[0]));
        assert_eq!(homography.image_of(7.0, 0.0), Some(corners[1]));
        assert_eq!(homography.image_of(7.0, 7.0), Some(corners[2]));
        assert_eq!(homography.image_of(0.0, 7.0), Some(corners[3]));
        let (u, v) = homography.preimage_of(corners[2]);
        assert!(
            (u - 7.0).abs() < 1e-9 && (v - 7.0).abs() < 1e-9,
            "the preimage inverts it: ({u}, {v})"
        );
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_quadrilateral_turning_the_other_way_or_flat_has_no_homography() {
        let anticlockwise = [
            Point::new(0, 0),
            Point::new(0, 10),
            Point::new(10, 10),
            Point::new(10, 0),
        ];
        assert_eq!(Homography::fitted(&anticlockwise, 7.0, 7.0), None);
        let flat = [
            Point::new(0, 0),
            Point::new(5, 0),
            Point::new(10, 0),
            Point::new(15, 0),
        ];
        assert_eq!(Homography::fitted(&flat, 7.0, 7.0), None);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_place_mapped_to_infinity_or_past_32_bits_has_no_image() {
        // The denominator vanishes at u = 1.
        let vanishing = Homography([1.0, 0.0, 0.0, 0.0, 1.0, 0.0, -1.0, 0.0]);
        assert_eq!(vanishing.image_of(1.0, 0.0), None);
        let huge = Homography([1e12, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]);
        assert_eq!(huge.image_of(1.0, 0.0), None);
        assert_eq!(coordinate(f64::NAN), None);
        assert_eq!(coordinate(-2_147_483_648.0), Some(i32::MIN));
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_pixel_and_a_point_name_each_other_inside_the_image() {
        assert_eq!(Point::of_pixel(3, 4), Point::new(3, 4));
        assert_eq!(Point::of_pixel(usize::MAX, 4), Point::new(i32::MAX, 4));
        assert_eq!(Point::new(3, 4).pixel(4, 5), Some((3, 4)));
        assert_eq!(Point::new(4, 4).pixel(4, 5), None);
        assert_eq!(Point::new(3, 5).pixel(4, 5), None);
        assert_eq!(Point::new(-1, 0).pixel(4, 5), None);
    }
}
