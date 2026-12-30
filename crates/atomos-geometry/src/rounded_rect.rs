// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/rounded_rect.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what atomos calls,
// its four corners of one radius (kurbo's `RoundedRectRadii` not taken).

//! A rectangle with rounded corners.

use std::f64::consts::{FRAC_PI_2, FRAC_PI_4};
use std::iter;

use crate::{Arc, PathEl, Point, Rect, Shape};

/// A rectangle whose four corners are quarter circles of one radius.
///
/// Its rectangle has its corners ordered, and its radius is unsigned and
/// at most half its shorter side.
///
/// ```
/// use atomos_geometry::{Rect, RoundedRect, Shape};
///
/// // One radius for all four corners (kurbo's example, its corners of
/// // several radii not taken).
/// let rounded = RoundedRect::from_rect(Rect::new(0.0, 0.0, 10.0, 10.0), 5.0);
/// // Rounded by half its side, a square is a circle.
/// assert!((rounded.area() - 25.0 * std::f64::consts::PI).abs() < 1e-9);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct RoundedRect {
    /// The rectangle, `x0 <= x1` and `y0 <= y1`.
    rect: Rect,
    /// The corners' radius.
    radius: f64,
}

impl RoundedRect {
    /// `rect` with its corners ordered, rounded by `radius`: unsigned, and
    /// at most half the shorter side (a NaN radius is taken as that).
    #[must_use]
    pub fn from_rect(rect: Rect, radius: f64) -> Self {
        let rect = rect.abs();
        let shortest_side = rect.width().min(rect.height());
        Self {
            rect,
            radius: radius.abs().min(shortest_side / 2.0),
        }
    }
}

impl Shape for RoundedRect {
    /// The rounded rectangle clockwise on a y-down plane from the top of
    /// its left side, closed: four lines and four quarter arcs, each drawn
    /// as [`Arc::append_iter`] does.
    fn path_elements(&self, tolerance: f64) -> impl Iterator<Item = PathEl> {
        let Rect { x0, y0, x1, y1 } = self.rect;
        let r = self.radius;
        let corner = |quarter: f64, centre: Point| {
            Arc::new(centre, (r, r), FRAC_PI_2 * quarter, FRAC_PI_2, 0.0).append_iter(tolerance)
        };
        iter::once(PathEl::MoveTo(Point::new(x0, y0 + r)))
            .chain(corner(2.0, Point::new(x0 + r, y0 + r)))
            .chain(iter::once(PathEl::LineTo(Point::new(x1 - r, y0))))
            .chain(corner(3.0, Point::new(x1 - r, y0 + r)))
            .chain(iter::once(PathEl::LineTo(Point::new(x1, y1 - r))))
            .chain(corner(0.0, Point::new(x1 - r, y1 - r)))
            .chain(iter::once(PathEl::LineTo(Point::new(x0 + r, y1))))
            .chain(corner(1.0, Point::new(x0 + r, y1 - r)))
            .chain(iter::once(PathEl::ClosePath))
    }

    /// The rectangle's area less, at each corner, the square about the
    /// quarter circle and plus the quarter circle.
    fn area(&self) -> f64 {
        self.rect.area() + 4.0 * (FRAC_PI_4 - 1.0) * self.radius * self.radius
    }

    fn bounding_box(&self) -> Rect {
        self.rect
    }
}

#[cfg(test)]
mod tests {
    use crate::{Circle, PathEl, Point, Rect, RoundedRect, Shape};

    /// Ported from kurbo's `rounded_rect::tests::area`.
    ///
    /// Verifies: REQ-GEOMETRY-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_rounded_rect_spans_a_rectangle_to_a_circle() {
        let rect = Rect::new(0.0, 0.0, 100.0, 100.0);
        let square = RoundedRect::from_rect(rect, 0.0);
        assert!((rect.area() - square.area()).abs() < 1e-9);
        let circle = Circle::new((0.0, 0.0), 50.0);
        let round = RoundedRect::from_rect(rect, 50.0);
        assert!((circle.area() - round.area()).abs() < 1e-9);
    }

    /// Ported from kurbo's `rounded_rect::tests::bez_conversion`, its winding
    /// number not taken.
    ///
    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_rounded_rect_s_area_is_its_path_s() {
        let rounded = RoundedRect::from_rect(Rect::new(-5.0, -5.0, 10.0, 20.0), 5.0);
        assert!((rounded.area() - rounded.to_path(1e-9).area()).abs() < 1e-7);
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: boundary. Oracle: specification.
    #[test]
    fn the_rectangle_is_ordered_and_the_radius_clamped() {
        let rounded = RoundedRect::from_rect(Rect::new(10.0, 20.0, 0.0, 0.0), -30.0);
        assert_eq!(rounded.rect, Rect::new(0.0, 0.0, 10.0, 20.0));
        assert_eq!(rounded.radius, 5.0);
        assert_eq!(rounded.bounding_box(), Rect::new(0.0, 0.0, 10.0, 20.0));
        assert_eq!(
            RoundedRect::from_rect(Rect::new(0.0, 0.0, 10.0, 20.0), 2.0).radius,
            2.0
        );
        assert_eq!(
            RoundedRect::from_rect(Rect::new(0.0, 0.0, 10.0, 20.0), f64::NAN).radius,
            5.0
        );
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_rounded_rect_s_path_runs_its_sides_and_corners_in_turn() {
        let rounded = RoundedRect::from_rect(Rect::new(0.0, 0.0, 10.0, 20.0), 2.0);
        let elements: Vec<PathEl> = rounded.path_elements(0.1).collect();
        // A move, a quarter arc of one cubic per corner, three lines, and a
        // close that draws the fourth side.
        assert_eq!(elements.len(), 9);
        assert_eq!(elements[0], PathEl::MoveTo(Point::new(0.0, 2.0)));
        assert_eq!(elements[2], PathEl::LineTo(Point::new(8.0, 0.0)));
        assert_eq!(elements[4], PathEl::LineTo(Point::new(10.0, 18.0)));
        assert_eq!(elements[6], PathEl::LineTo(Point::new(2.0, 20.0)));
        assert_eq!(elements[8], PathEl::ClosePath);
        let corner_ends = [(2.0, 0.0), (10.0, 2.0), (8.0, 20.0), (0.0, 18.0)];
        for (index, (x, y)) in [1, 3, 5, 7].into_iter().zip(corner_ends) {
            let end = elements[index]
                .end_point()
                .expect("a corner ends somewhere");
            assert!((end - Point::new(x, y)).hypot() < 1e-12, "{index}: {end:?}");
        }
    }

    /// Verifies: REQ-GEOMETRY-3, REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_hostile_rounded_rect_draws_bounded_segments() {
        for rect in [
            Rect::new(0.0, 0.0, f64::INFINITY, 1e300),
            Rect::new(f64::NAN, 0.0, 1.0, 1.0),
            Rect::new(0.0, 0.0, 0.0, 0.0),
        ] {
            for radius in [f64::INFINITY, f64::NAN, 1e300, 0.0] {
                for tolerance in [0.0, f64::NAN, 1.0] {
                    let count = RoundedRect::from_rect(rect, radius)
                        .path_elements(tolerance)
                        .count();
                    assert!(
                        (6..=6 + 4 * 104).contains(&count),
                        "{rect:?} {radius}: {count}"
                    );
                }
            }
        }
    }
}
