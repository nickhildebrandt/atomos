// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The plane a drawing is laid out in: lengths on a fixed grid of a tenth
//! of a CSS pixel, points, rectangles and segments, and the exact tests
//! the check is made of.
//!
//! Every coordinate is a whole number of tenths of a pixel ([`Length`]), so
//! that the drawing the check judges is the drawing the writer writes, to
//! the digit, and the SVG is the same bytes for the same drawing on every
//! machine: no float is formatted. A layout computes in floating point and
//! puts its result on the grid with [`Length::pixels`]; from there on the
//! tests of overlap, containment and crossing are exact integer arithmetic.

use std::fmt;
use std::ops::{Add, Neg, Sub};

/// How many steps of the grid a CSS pixel holds.
pub const STEPS_PER_PIXEL: i32 = 10;

/// A length or a coordinate on the grid: a whole number of tenths of a CSS
/// pixel. The y axis points down, as SVG's does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Length(i32);

impl Length {
    /// Nought.
    pub const ZERO: Self = Self(0);

    /// The length of `steps` tenths of a pixel.
    #[must_use]
    pub const fn steps(steps: i32) -> Self {
        Self(steps)
    }

    /// The length of `pixels` whole pixels; one beyond the grid's range at
    /// the range's end.
    #[must_use]
    pub const fn whole(pixels: i32) -> Self {
        Self(pixels.saturating_mul(STEPS_PER_PIXEL))
    }

    /// `pixels` on the grid: the nearest tenth, a half away from nought;
    /// a value beyond the grid's range, or no number, at the range's end
    /// (nought for no number).
    #[must_use]
    pub fn pixels(pixels: f64) -> Self {
        let steps = (pixels * f64::from(STEPS_PER_PIXEL)).round();
        if steps.is_nan() {
            Self(0)
        } else if steps >= f64::from(i32::MAX) {
            Self(i32::MAX)
        } else if steps <= f64::from(i32::MIN) {
            Self(i32::MIN)
        } else {
            // In range and whole, so the conversion is exact.
            Self(whole_steps(steps))
        }
    }

    /// The tenths of a pixel it is.
    #[must_use]
    pub const fn in_steps(self) -> i32 {
        self.0
    }

    /// It in pixels, for a layout's arithmetic.
    #[must_use]
    pub fn in_pixels(self) -> f64 {
        f64::from(self.0) / f64::from(STEPS_PER_PIXEL)
    }

    /// The larger of the two.
    #[must_use]
    pub fn max(self, other: Self) -> Self {
        Self(self.0.max(other.0))
    }

    /// The smaller of the two.
    #[must_use]
    pub fn min(self, other: Self) -> Self {
        Self(self.0.min(other.0))
    }

    /// Half of it, towards nought.
    #[must_use]
    pub const fn half(self) -> Self {
        Self(self.0 / 2)
    }

    /// It `times` over, saturating at the grid's range.
    #[must_use]
    pub const fn times(self, times: i32) -> Self {
        Self(self.0.saturating_mul(times))
    }
}

/// `steps`, a whole number within `i32`'s range, as one.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the caller has rounded it and bounded it to i32's range, where the conversion is exact"
)]
fn whole_steps(steps: f64) -> i32 {
    steps as i32
}

impl Add for Length {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

impl Sub for Length {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self(self.0.saturating_sub(other.0))
    }
}

impl Neg for Length {
    type Output = Self;

    fn neg(self) -> Self {
        Self(self.0.saturating_neg())
    }
}

/// The length in pixels as SVG writes a number: the shortest decimal,
/// `12`, `12.5`, `-0.3`, never an exponent.
impl fmt::Display for Length {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let steps = i64::from(self.0);
        let sign = if steps < 0 { "-" } else { "" };
        let magnitude = steps.abs();
        let whole = magnitude / i64::from(STEPS_PER_PIXEL);
        let tenth = magnitude % i64::from(STEPS_PER_PIXEL);
        if tenth == 0 {
            write!(formatter, "{sign}{whole}")
        } else {
            write!(formatter, "{sign}{whole}.{tenth}")
        }
    }
}

/// A point of the plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Point {
    /// Its distance from the left edge.
    pub x: Length,
    /// Its distance from the top edge.
    pub y: Length,
}

impl Point {
    /// The point at `x`, `y`.
    #[must_use]
    pub const fn new(x: Length, y: Length) -> Self {
        Self { x, y }
    }

    /// The point `dx` across and `dy` down from it.
    #[must_use]
    pub fn moved(self, dx: Length, dy: Length) -> Self {
        Self::new(self.x + dx, self.y + dy)
    }
}

/// A rectangle with its sides along the axes: a node's box, a cluster's, a
/// text's line box. Its width and height are never below nought.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Rectangle {
    left: Length,
    top: Length,
    width: Length,
    height: Length,
}

impl Rectangle {
    /// The rectangle whose top left corner is `corner`, `width` wide and
    /// `height` high, a negative extent taken as nought.
    #[must_use]
    pub fn new(corner: Point, width: Length, height: Length) -> Self {
        Self {
            left: corner.x,
            top: corner.y,
            width: width.max(Length::ZERO),
            height: height.max(Length::ZERO),
        }
    }

    /// The smallest rectangle holding both corners.
    #[must_use]
    pub fn spanning(first: Point, second: Point) -> Self {
        let left = first.x.min(second.x);
        let top = first.y.min(second.y);
        Self::new(
            Point::new(left, top),
            first.x.max(second.x) - left,
            first.y.max(second.y) - top,
        )
    }

    /// Its left edge.
    #[must_use]
    pub const fn left(&self) -> Length {
        self.left
    }

    /// Its top edge.
    #[must_use]
    pub const fn top(&self) -> Length {
        self.top
    }

    /// Its right edge.
    #[must_use]
    pub fn right(&self) -> Length {
        self.left + self.width
    }

    /// Its bottom edge.
    #[must_use]
    pub fn bottom(&self) -> Length {
        self.top + self.height
    }

    /// Its width.
    #[must_use]
    pub const fn width(&self) -> Length {
        self.width
    }

    /// Its height.
    #[must_use]
    pub const fn height(&self) -> Length {
        self.height
    }

    /// Its top left corner.
    #[must_use]
    pub const fn corner(&self) -> Point {
        Point::new(self.left, self.top)
    }

    /// It moved `dx` across and `dy` down.
    #[must_use]
    pub fn moved(&self, dx: Length, dy: Length) -> Self {
        Self::new(self.corner().moved(dx, dy), self.width, self.height)
    }

    /// It grown by `margin` on every side; shrunk, for a negative margin,
    /// to nought across or down at the least, about its middle.
    #[must_use]
    pub fn inflated(&self, margin: Length) -> Self {
        // Each way: its two sides moved, or both at its middle where they
        // would pass each other.
        let span = |low: Length, size: Length| {
            let (from, to) = (low - margin, low + size + margin);
            if to < from {
                let middle = low + size.half();
                (middle, middle)
            } else {
                (from, to)
            }
        };
        let (left, right) = span(self.left, self.width);
        let (top, bottom) = span(self.top, self.height);
        Self::spanning(Point::new(left, top), Point::new(right, bottom))
    }

    /// The smallest rectangle holding it and `other`.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let left = self.left.min(other.left);
        let top = self.top.min(other.top);
        Self::new(
            Point::new(left, top),
            self.right().max(other.right()) - left,
            self.bottom().max(other.bottom()) - top,
        )
    }

    /// Whether the insides of the two share a point: rectangles that only
    /// touch along an edge do not.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.left < other.right()
            && other.left < self.right()
            && self.top < other.bottom()
            && other.top < self.bottom()
    }

    /// Whether the two share a point, their edges included.
    #[must_use]
    pub fn meets(&self, other: &Self) -> bool {
        self.left <= other.right()
            && other.left <= self.right()
            && self.top <= other.bottom()
            && other.top <= self.bottom()
    }

    /// Whether `other` lies within it, its edges allowed on its edges.
    #[must_use]
    pub fn contains(&self, other: &Self) -> bool {
        other.left >= self.left
            && other.top >= self.top
            && other.right() <= self.right()
            && other.bottom() <= self.bottom()
    }

    /// Whether `point` lies strictly inside it.
    #[must_use]
    pub fn holds(&self, point: Point) -> bool {
        point.x > self.left
            && point.x < self.right()
            && point.y > self.top
            && point.y < self.bottom()
    }

    /// Its four corners, clockwise from the top left.
    #[must_use]
    pub fn corners(&self) -> [Point; 4] {
        [
            Point::new(self.left, self.top),
            Point::new(self.right(), self.top),
            Point::new(self.right(), self.bottom()),
            Point::new(self.left, self.bottom()),
        ]
    }
}

/// A straight piece of a line, from one point to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Segment {
    /// Where it begins.
    pub from: Point,
    /// Where it ends.
    pub to: Point,
}

impl Segment {
    /// The segment from `from` to `to`.
    #[must_use]
    pub const fn new(from: Point, to: Point) -> Self {
        Self { from, to }
    }

    /// The smallest rectangle holding it.
    #[must_use]
    pub fn extent(&self) -> Rectangle {
        Rectangle::spanning(self.from, self.to)
    }

    /// Its length in pixels.
    #[must_use]
    pub fn length(&self) -> f64 {
        let (dx, dy) = self.delta();
        (dx * dx + dy * dy).sqrt()
    }

    /// How far it runs across and down, in pixels.
    fn delta(&self) -> (f64, f64) {
        (
            (self.to.x - self.from.x).in_pixels(),
            (self.to.y - self.from.y).in_pixels(),
        )
    }

    /// The point a fraction `t` of the way along it, from nought at its
    /// start to one at its end, in pixels.
    #[must_use]
    pub fn at(&self, t: f64) -> (f64, f64) {
        let (dx, dy) = self.delta();
        (
            self.from.x.in_pixels() + t * dx,
            self.from.y.in_pixels() + t * dy,
        )
    }

    /// Whether it passes through the inside of `rectangle`: touching an
    /// edge or a corner from outside does not. Exact: the separating axes
    /// of a segment and a rectangle are the two axes and the segment's
    /// normal.
    #[must_use]
    pub fn enters(&self, rectangle: &Rectangle) -> bool {
        if rectangle.width() == Length::ZERO || rectangle.height() == Length::ZERO {
            return false;
        }
        let extent = self.extent();
        let across = extent.left() < rectangle.right() && extent.right() > rectangle.left();
        let down = extent.top() < rectangle.bottom() && extent.bottom() > rectangle.top();
        if !(across && down) {
            return false;
        }
        if self.from == self.to {
            // A segment of no length is a point, inside by the test above.
            return true;
        }
        let sides = rectangle
            .corners()
            .map(|corner| orientation(self.from, self.to, corner));
        sides.iter().any(|side| *side < 0) && sides.iter().any(|side| *side > 0)
    }

    /// Where it and `other` cross properly, each passing from one side of
    /// the other to its other side; `None` where they do not, or only
    /// touch, meet at an end or run along each other.
    #[must_use]
    pub fn crossing(&self, other: &Self) -> Option<(f64, f64)> {
        let first = orientation(self.from, self.to, other.from);
        let second = orientation(self.from, self.to, other.to);
        let third = orientation(other.from, other.to, self.from);
        let fourth = orientation(other.from, other.to, self.to);
        let apart = |one: i128, two: i128| (one > 0 && two < 0) || (one < 0 && two > 0);
        if !(apart(first, second) && apart(third, fourth)) {
            return None;
        }
        // Exact signs decided it; the point itself is for the drawing's
        // jumps and the report, where a tenth of a pixel is enough.
        let fraction = int_to_f64(third) / (int_to_f64(third) - int_to_f64(fourth));
        Some(self.at(fraction))
    }

    /// The distance in pixels from the point `point`, given in pixels, to
    /// the nearest point of it.
    #[must_use]
    pub fn distance(&self, point: (f64, f64)) -> f64 {
        let (dx, dy) = self.delta();
        let (x, y) = (self.from.x.in_pixels(), self.from.y.in_pixels());
        let squared = dx * dx + dy * dy;
        let t = if squared == 0.0 {
            0.0
        } else {
            (((point.0 - x) * dx + (point.1 - y) * dy) / squared).clamp(0.0, 1.0)
        };
        let (ex, ey) = (point.0 - x - t * dx, point.1 - y - t * dy);
        (ex * ex + ey * ey).sqrt()
    }
}

/// Twice the signed area of the triangle `a`, `b`, `c`: above nought where
/// `c` lies to the right of the way from `a` to `b` as SVG draws it (its y
/// axis pointing down), below where to the left, nought where on its line. Exact for
/// every three points: a difference of two steps is below 2^33 in
/// magnitude, a product below 2^66.
pub(crate) fn orientation(a: Point, b: Point, c: Point) -> i128 {
    let (ax, ay) = (i128::from(a.x.in_steps()), i128::from(a.y.in_steps()));
    let (bx, by) = (i128::from(b.x.in_steps()), i128::from(b.y.in_steps()));
    let (cx, cy) = (i128::from(c.x.in_steps()), i128::from(c.y.in_steps()));
    (bx - ax) * (cy - ay) - (by - ay) * (cx - ax)
}

/// The dot product of the ways from `a` to `b` and from `a` to `c`, in
/// steps squared: above nought where they point the same half of the
/// plane. Exact for every three points.
pub(crate) fn alignment(a: Point, b: Point, c: Point) -> i128 {
    let (ax, ay) = (i128::from(a.x.in_steps()), i128::from(a.y.in_steps()));
    let (bx, by) = (i128::from(b.x.in_steps()), i128::from(b.y.in_steps()));
    let (cx, cy) = (i128::from(c.x.in_steps()), i128::from(c.y.in_steps()));
    (bx - ax) * (cx - ax) + (by - ay) * (cy - ay)
}

/// An orientation as a float, exact for every orientation below 2^53 in
/// magnitude -- every one of a drawing the check takes, whose coordinates
/// stay below 2^24 steps -- and the nearest float beyond.
#[expect(
    clippy::cast_precision_loss,
    reason = "exact below 2^53, which every drawing the check takes stays below; the nearest float beyond"
)]
fn int_to_f64(value: i128) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::{Length, Point, Rectangle, Segment, int_to_f64, orientation};

    fn point(x: i32, y: i32) -> Point {
        Point::new(Length::whole(x), Length::whole(y))
    }

    /// Verifies: REQ-DIAGRAM-17. Technique: boundary. Oracle: specification.
    #[test]
    fn a_length_is_written_as_its_shortest_decimal_of_pixels() {
        for (steps, written) in [
            (0, "0"),
            (10, "1"),
            (125, "12.5"),
            (-3, "-0.3"),
            (-10, "-1"),
            (i32::MAX, "214748364.7"),
            (i32::MIN, "-214748364.8"),
        ] {
            assert_eq!(Length::steps(steps).to_string(), written, "{steps}");
        }
    }

    /// Verifies: REQ-DIAGRAM-17. Technique: boundary. Oracle: specification.
    #[test]
    fn pixels_go_to_the_nearest_tenth_and_stop_at_the_grid_s_ends() {
        assert_eq!(Length::pixels(1.04), Length::steps(10));
        assert_eq!(Length::pixels(1.05), Length::steps(11));
        assert_eq!(Length::pixels(-1.05), Length::steps(-11));
        assert_eq!(Length::pixels(f64::NAN), Length::ZERO);
        assert_eq!(Length::pixels(1e12), Length::steps(i32::MAX));
        assert_eq!(Length::pixels(-1e12), Length::steps(i32::MIN));
        assert_eq!(Length::pixels(f64::INFINITY), Length::steps(i32::MAX));
        assert!((Length::steps(-25).in_pixels() + 2.5).abs() < 1e-12);
    }

    /// Verifies: REQ-DIAGRAM-17. Technique: partition. Oracle: specification.
    #[test]
    fn lengths_add_subtract_and_halve_saturating() {
        assert_eq!(
            Length::steps(i32::MAX) + Length::steps(1),
            Length::steps(i32::MAX)
        );
        assert_eq!(
            Length::steps(i32::MIN) - Length::steps(1),
            Length::steps(i32::MIN)
        );
        assert_eq!(-Length::steps(i32::MIN), Length::steps(i32::MAX));
        assert_eq!(Length::steps(-7).half(), Length::steps(-3));
        assert_eq!(Length::whole(3).times(2), Length::whole(6));
        assert_eq!(Length::whole(i32::MAX), Length::steps(i32::MAX));
        assert_eq!(Length::whole(i32::MIN), Length::steps(i32::MIN));
        assert_eq!(Length::whole(3).max(Length::whole(4)), Length::whole(4));
        assert_eq!(Length::whole(3).min(Length::whole(4)), Length::whole(3));
    }

    /// Verifies: REQ-DIAGRAM-22. Technique: boundary. Oracle: specification.
    #[test]
    fn rectangles_that_touch_meet_but_do_not_overlap() {
        let left = Rectangle::new(point(0, 0), Length::whole(10), Length::whole(10));
        let touching = Rectangle::new(point(10, 0), Length::whole(10), Length::whole(10));
        let into = Rectangle::new(point(9, 9), Length::whole(10), Length::whole(10));
        let apart = Rectangle::new(point(11, 0), Length::whole(1), Length::whole(1));
        assert!(!left.overlaps(&touching) && left.meets(&touching));
        assert!(left.overlaps(&into) && into.overlaps(&left));
        assert!(!left.meets(&apart));
        assert!(left.contains(&left) && !left.contains(&into));
        assert!(left.holds(point(5, 5)) && !left.holds(point(10, 5)));
        assert_eq!(
            left.union(&apart),
            Rectangle::new(point(0, 0), Length::whole(12), Length::whole(10))
        );
        assert_eq!(
            left.inflated(Length::whole(-6)),
            Rectangle::new(point(5, 5), Length::ZERO, Length::ZERO)
        );
        // Shrunk past nought, still at its middle, never outside itself.
        assert_eq!(
            left.inflated(Length::whole(-20)),
            Rectangle::new(point(5, 5), Length::ZERO, Length::ZERO)
        );
        assert_eq!(
            left.inflated(Length::whole(-2)),
            Rectangle::new(point(2, 2), Length::whole(6), Length::whole(6))
        );
        assert_eq!(
            left.moved(Length::whole(1), Length::whole(2)).corner(),
            point(1, 2)
        );
        assert_eq!(
            Rectangle::spanning(point(4, 9), point(1, 2)).bottom(),
            Length::whole(9)
        );
    }

    /// Verifies: REQ-DIAGRAM-22. Technique: partition. Oracle: specification.
    #[test]
    fn a_segment_enters_a_rectangle_only_through_its_inside() {
        let square = Rectangle::new(point(10, 10), Length::whole(10), Length::whole(10));
        // Through, along an inside line, ending inside, a point inside.
        assert!(Segment::new(point(0, 15), point(30, 15)).enters(&square));
        assert!(Segment::new(point(0, 0), point(30, 30)).enters(&square));
        assert!(Segment::new(point(15, 0), point(15, 12)).enters(&square));
        assert!(Segment::new(point(15, 15), point(15, 15)).enters(&square));
        // Along an edge, to an edge, through a corner alone, beside it.
        assert!(!Segment::new(point(0, 10), point(30, 10)).enters(&square));
        assert!(!Segment::new(point(15, 0), point(15, 10)).enters(&square));
        assert!(!Segment::new(point(0, 20), point(10, 10)).enters(&square));
        assert!(!Segment::new(point(0, 0), point(10, 10)).enters(&square));
        assert!(!Segment::new(point(0, 30), point(30, 21)).enters(&square));
        // A rectangle of no extent has no inside.
        let flat = Rectangle::new(point(10, 10), Length::whole(10), Length::ZERO);
        assert!(!Segment::new(point(0, 10), point(30, 10)).enters(&flat));
    }

    /// Verifies: REQ-DIAGRAM-28. Technique: partition. Oracle: specification.
    #[test]
    fn segments_cross_only_where_each_passes_through_the_other() {
        let across = Segment::new(point(0, 5), point(10, 5));
        let down = Segment::new(point(5, 0), point(5, 10));
        let (x, y) = across.crossing(&down).unwrap_or((-1.0, -1.0));
        assert!((x - 5.0).abs() < 1e-9 && (y - 5.0).abs() < 1e-9);
        // Meeting at an end, touching, running along, apart.
        assert_eq!(
            across.crossing(&Segment::new(point(10, 5), point(10, 9))),
            None
        );
        assert_eq!(
            across.crossing(&Segment::new(point(5, 5), point(5, 9))),
            None
        );
        assert_eq!(
            across.crossing(&Segment::new(point(2, 5), point(20, 5))),
            None
        );
        assert_eq!(
            across.crossing(&Segment::new(point(0, 6), point(10, 6))),
            None
        );
    }

    /// Verifies: REQ-DIAGRAM-27. Technique: partition. Oracle: specification.
    #[test]
    fn a_distance_is_to_the_nearest_point_of_the_segment() {
        let segment = Segment::new(point(0, 0), point(10, 0));
        assert!((segment.distance((5.0, 3.0)) - 3.0).abs() < 1e-12);
        assert!((segment.distance((13.0, 4.0)) - 5.0).abs() < 1e-12);
        assert!((segment.distance((-3.0, -4.0)) - 5.0).abs() < 1e-12);
        let dot = Segment::new(point(1, 1), point(1, 1));
        assert!((dot.distance((4.0, 5.0)) - 5.0).abs() < 1e-12);
        assert!((segment.length() - 10.0).abs() < 1e-12);
        assert_eq!(segment.at(0.5), (5.0, 0.0));
    }

    /// Verifies: REQ-DIAGRAM-22. Technique: boundary. Oracle: specification.
    #[test]
    fn an_orientation_is_exact_and_widens_exactly() {
        let far = Length::steps(1 << 24);
        let origin = Point::new(Length::ZERO, Length::ZERO);
        let value = orientation(origin, Point::new(far, Length::ZERO), Point::new(far, far));
        assert_eq!(value, 1_i128 << 48);
        // At the grid's ends, exact still.
        let (low, high) = (Length::steps(i32::MIN), Length::steps(i32::MAX));
        let span = i128::from(i32::MAX) - i128::from(i32::MIN);
        assert_eq!(
            orientation(
                Point::new(low, low),
                Point::new(high, low),
                Point::new(high, high)
            ),
            span * span
        );
        assert_eq!(int_to_f64(value), 2_f64.powi(48));
        assert_eq!(int_to_f64(-value), -(2_f64.powi(48)));
        assert_eq!(int_to_f64(-1), -1.0);
    }
}
