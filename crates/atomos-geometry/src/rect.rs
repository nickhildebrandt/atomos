// SPDX-License-Identifier: Apache-2.0

//! Follows `kurbo`: `src/rect.rs`; trimmed to what atomos calls, `center`
//! named `centre`, and the alternate `Debug` form written without kurbo's
//! `Size`.
//!
//! An axis-aligned rectangle.

use std::fmt;

use crate::{PathEl, Point, Shape};

/// An axis-aligned rectangle, from its minimum to its maximum coordinates.
///
/// Nothing forbids a negative width or height; where one matters, the
/// method says what it makes of it.
#[derive(Clone, Copy, PartialEq, Default)]
pub struct Rect {
    /// The minimum x coordinate: the left edge.
    pub x0: f64,
    /// The minimum y coordinate: the top edge where y points down.
    pub y0: f64,
    /// The maximum x coordinate: the right edge.
    pub x1: f64,
    /// The maximum y coordinate: the bottom edge where y points down.
    pub y1: f64,
}

impl Rect {
    /// The empty rectangle at the origin.
    pub const ZERO: Rect = Rect::new(0., 0., 0., 0.);

    /// The rectangle from `x0`, `y0` to `x1`, `y1`.
    #[must_use]
    pub const fn new(x0: f64, y0: f64, x1: f64, y1: f64) -> Rect {
        Rect { x0, y0, x1, y1 }
    }

    /// The rectangle with the corners `p0` and `p1`, of no negative width
    /// or height.
    #[must_use]
    pub fn from_points(p0: impl Into<Point>, p1: impl Into<Point>) -> Rect {
        let p0 = p0.into();
        let p1 = p1.into();
        Rect::new(p0.x, p0.y, p1.x, p1.y).abs()
    }

    /// The width, `x1 - x0`.
    #[must_use]
    pub const fn width(&self) -> f64 {
        self.x1 - self.x0
    }

    /// The height, `y1 - y0`.
    #[must_use]
    pub const fn height(&self) -> f64 {
        self.y1 - self.y0
    }

    /// The centre point.
    #[must_use]
    pub const fn centre(&self) -> Point {
        Point::new(
            f64::midpoint(self.x0, self.x1),
            f64::midpoint(self.y0, self.y1),
        )
    }

    /// The same extent with no negative width or height.
    #[must_use]
    pub const fn abs(&self) -> Rect {
        let Rect { x0, y0, x1, y1 } = *self;
        Rect::new(x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1))
    }

    /// The smallest rectangle that holds this one and `other`, both of no
    /// negative width or height.
    #[must_use]
    pub const fn union(&self, other: Rect) -> Rect {
        Rect::new(
            self.x0.min(other.x0),
            self.y0.min(other.y0),
            self.x1.max(other.x1),
            self.y1.max(other.y1),
        )
    }

    /// The smallest rectangle that holds this one and the point `p`; a
    /// run of them over points from one of them makes the rectangle that
    /// holds them all.
    #[must_use]
    pub const fn union_pt(&self, p: Point) -> Rect {
        Rect::new(
            self.x0.min(p.x),
            self.y0.min(p.y),
            self.x1.max(p.x),
            self.y1.max(p.y),
        )
    }

    /// The rectangle both this one and `other` hold, of no negative width
    /// or height: empty where they do not meet, or where either has a
    /// negative width or height.
    #[must_use]
    pub const fn intersect(&self, other: Rect) -> Rect {
        let x0 = self.x0.max(other.x0);
        let y0 = self.y0.max(other.y0);
        let x1 = self.x1.min(other.x1);
        let y1 = self.y1.min(other.y1);
        Rect::new(x0, y0, x1.max(x0), y1.max(y0))
    }

    /// The rectangle grown by `width` on the left and the right and by
    /// `height` above and below; a negative amount shrinks it.
    #[must_use]
    pub const fn inflate(&self, width: f64, height: f64) -> Rect {
        Rect::new(
            self.x0 - width,
            self.y0 - height,
            self.x1 + width,
            self.y1 + height,
        )
    }
}

impl Shape for Rect {
    /// The outline, clockwise where y points down and the area is
    /// positive: a move to `(x0, y0)`, three lines and a close.
    fn path_elements(&self, _tolerance: f64) -> impl Iterator<Item = PathEl> {
        let Rect { x0, y0, x1, y1 } = *self;
        [
            PathEl::MoveTo(Point::new(x0, y0)),
            PathEl::LineTo(Point::new(x1, y0)),
            PathEl::LineTo(Point::new(x1, y1)),
            PathEl::LineTo(Point::new(x0, y1)),
            PathEl::ClosePath,
        ]
        .into_iter()
    }

    /// The width times the height: negative where one of them is.
    fn area(&self) -> f64 {
        self.width() * self.height()
    }

    fn bounding_box(&self) -> Rect {
        self.abs()
    }
}

/// kurbo's forms, which the frozen goldens of display lists read: `Rect {
/// x0: .., y0: .., x1: .., y1: .. }`, and with `{:#?}` its origin and its
/// size, as kurbo's `Size` wrote it, `<width>W\u{d7}<height>H`.
impl fmt::Debug for Rect {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if f.alternate() {
            write!(
                f,
                "Rect {{ origin: {:?}, size: {:?}W\u{d7}{:?}H }}",
                Point::new(self.x0, self.y0),
                self.width(),
                self.height()
            )
        } else {
            write!(
                f,
                "Rect {{ x0: {:?}, y0: {:?}, x1: {:?}, y1: {:?} }}",
                self.x0, self.y0, self.x1, self.y1
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Rect;
    use crate::{PathEl, Point, Shape};

    /// Ported from kurbo's `rect::tests::area_sign`, but for its winding
    /// numbers, which atomos does not keep.
    ///
    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_rectangle_s_area_and_its_path_s_agree_in_sign() {
        let r = Rect::new(0.0, 0.0, 10.0, 10.0);
        assert_eq!(r.area(), 100.0);
        assert_eq!(r.to_path(1e-9).area(), 100.0);
        let flipped = Rect::new(0.0, 10.0, 10.0, 0.0);
        assert_eq!(flipped.area(), -100.0);
        assert_eq!(flipped.to_path(1e-9).area(), -100.0);
        assert_eq!(flipped.bounding_box(), r);
    }

    /// Ported from kurbo's `rect::tests::rect_intersect_zero`.
    ///
    /// Verifies: REQ-GEOMETRY-1. Technique: boundary. Oracle: specification.
    #[test]
    fn rectangles_that_do_not_meet_intersect_in_an_empty_one() {
        let a = Rect::new(25., 101., 200., 130.);
        let b = Rect::new(0., 0., 100., 100.);
        for intersection in [a.intersect(b), b.intersect(a)] {
            assert_eq!((intersection.x0, intersection.x1), (25., 100.));
            assert_eq!(intersection.y0, intersection.y1);
            assert!([0., 100., 101., 130.].contains(&intersection.y0));
        }
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_rectangle_measures_grows_and_joins_others() {
        let r = Rect::from_points((4.0, 3.0), (0.0, -1.0));
        assert_eq!(r, Rect::new(0.0, -1.0, 4.0, 3.0));
        assert_eq!((r.width(), r.height()), (4.0, 4.0));
        assert_eq!(r.centre(), Point::new(2.0, 1.0));
        assert_eq!(r.inflate(1.0, -1.0), Rect::new(-1.0, 0.0, 5.0, 2.0));
        assert_eq!(
            r.union(Rect::new(-2.0, 0.0, 1.0, 5.0)),
            Rect::new(-2.0, -1.0, 4.0, 5.0)
        );
        assert_eq!(
            r.union_pt(Point::new(9.0, -3.0)),
            Rect::new(0.0, -3.0, 9.0, 3.0)
        );
        assert_eq!(
            r.intersect(Rect::new(1.0, 1.0, 9.0, 9.0)),
            Rect::new(1.0, 1.0, 4.0, 3.0)
        );
        assert_eq!(Rect::default(), Rect::new(0.0, 0.0, 0.0, 0.0));
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_rectangle_s_path_runs_clockwise_from_its_first_corner() {
        let elements: Vec<PathEl> = Rect::new(1.0, 2.0, 3.0, 4.0).path_elements(0.1).collect();
        assert_eq!(
            elements,
            [
                PathEl::MoveTo(Point::new(1.0, 2.0)),
                PathEl::LineTo(Point::new(3.0, 2.0)),
                PathEl::LineTo(Point::new(3.0, 4.0)),
                PathEl::LineTo(Point::new(1.0, 4.0)),
                PathEl::ClosePath,
            ]
        );
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_rectangle_of_nan_or_infinite_edges_keeps_its_defined_values() {
        let r = Rect::from_points((f64::NAN, 0.0), (1.0, f64::INFINITY));
        // min and max take the number where the other is NaN.
        assert_eq!((r.x0, r.x1), (1.0, 1.0));
        assert_eq!(r.y1, f64::INFINITY);
        // No width times an infinite height.
        assert!(r.area().is_nan());
        assert_eq!(r.to_path(f64::NAN).elements().len(), 5);
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: reference (kurbo 0.13.2's `Debug` of `Rect` and of its `Size`, which the frozen display lists were written with).
    #[test]
    fn a_rectangle_is_written_as_kurbo_wrote_it() {
        let r = Rect::new(1.0, 2.5, -3.0, 4.0);
        assert_eq!(
            format!("{r:?}"),
            "Rect { x0: 1.0, y0: 2.5, x1: -3.0, y1: 4.0 }"
        );
        assert_eq!(
            format!("{r:#?}"),
            "Rect { origin: (1.0, 2.5), size: -4.0W\u{d7}1.5H }"
        );
    }
}
