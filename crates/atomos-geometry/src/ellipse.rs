// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/ellipse.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what atomos calls.
// The closing of an ellipse's path is atomos's own.

//! An ellipse.

use std::f64::consts::PI;
use std::iter;

use crate::{Affine, Arc, PathEl, Point, Rect, Shape, Vec2};

/// An ellipse: the unit circle about the origin under an affine map.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Ellipse {
    /// The map of the unit circle onto the ellipse.
    inner: Affine,
}

impl Ellipse {
    /// The ellipse about `centre` of `radii`, its x axis turned by
    /// `x_rotation` radians; a negative radius draws the same ellipse.
    pub fn new(centre: impl Into<Point>, radii: impl Into<Vec2>, x_rotation: f64) -> Self {
        let centre = centre.into();
        let radii = radii.into();
        Self {
            inner: Affine::translate(centre.to_vec2())
                * Affine::rotate(x_rotation)
                * Affine::scale_non_uniform(radii.x.abs(), radii.y.abs()),
        }
    }
}

impl Shape for Ellipse {
    /// The ellipse from the end of its x axis towards positive angles,
    /// closed, as [`Arc::append_iter`] draws a whole turn of it.
    fn path_elements(&self, tolerance: f64) -> impl Iterator<Item = PathEl> {
        let arc = Arc::new(
            self.inner.translation().to_point(),
            self.inner.svd_singular_values(),
            0.0,
            2.0 * PI,
            self.inner.svd_post_scale_rotation(),
        );
        let start = arc.centre + crate::arc::sample_ellipse(arc.radii, arc.x_rotation, 0.0);
        iter::once(PathEl::MoveTo(start))
            .chain(arc.append_iter(tolerance))
            .chain(iter::once(PathEl::ClosePath))
    }

    /// `pi` times the map's determinant, unsigned: the unit circle's area
    /// under the map.
    fn area(&self) -> f64 {
        PI * self.inner.determinant().abs()
    }

    /// The tight bounds: about the centre, half widths of the lengths of the
    /// map's rows (<https://www.iquilezles.org/www/articles/ellipses/ellipses.htm>).
    #[expect(
        clippy::many_single_char_names,
        reason = "the map's coefficients a to d and its translation x, y, as the article names them"
    )]
    fn bounding_box(&self) -> Rect {
        let [a, b, c, d, x, y] = self.inner.as_coeffs();
        let range_x = (a * a + c * c).sqrt();
        let range_y = (b * b + d * d).sqrt();
        Rect::new(x - range_x, y - range_y, x + range_x, y + range_y)
    }
}

#[cfg(test)]
mod tests {
    use std::f64::consts::PI;

    use crate::{Ellipse, PathEl, Point, Rect, Shape};

    /// Ported from kurbo's `ellipse::tests::area_sign`, its winding numbers
    /// not taken.
    ///
    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_ellipse_s_area_is_its_path_s_whatever_the_radius_sign() {
        let centre = Point::new(5.0, 5.0);
        let circle = Ellipse::new(centre, (5.0, 5.0), 1.0);
        assert!((circle.area() - 25.0 * PI).abs() < 1e-7);
        for radii in [(5.0, 10.0), (-5.0, 10.0)] {
            let ellipse = Ellipse::new(centre, radii, 1.0);
            assert!((ellipse.area() - 50.0 * PI).abs() < 1e-7);
            assert!((ellipse.area() - ellipse.to_path(1e-9).area()).abs() < 1e-7);
        }
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_ellipse_s_path_starts_on_its_axis_and_closes() {
        let ellipse = Ellipse::new((1.0, 2.0), (4.0, 3.0), 0.0);
        let elements: Vec<PathEl> = ellipse.path_elements(0.1).collect();
        assert_eq!(
            elements.first(),
            Some(&PathEl::MoveTo(Point::new(5.0, 2.0)))
        );
        assert_eq!(elements.last(), Some(&PathEl::ClosePath));
        // A cubic before the close ends at the start.
        assert!(
            matches!(
                elements.iter().rev().nth(1),
                Some(PathEl::CurveTo(_, _, end)) if (*end - Point::new(5.0, 2.0)).hypot() < 1e-12
            ),
            "{elements:?}"
        );
        assert_eq!(elements.len(), 6);
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_ellipse_s_bounds_are_tight() {
        let upright = Ellipse::new((1.0, 2.0), (4.0, 3.0), 0.0);
        assert_eq!(upright.bounding_box(), Rect::new(-3.0, -1.0, 5.0, 5.0));
        // Turned a quarter, its axes swap.
        let turned = Ellipse::new((1.0, 2.0), (4.0, 3.0), PI / 2.0).bounding_box();
        let expected = Rect::new(-2.0, -2.0, 4.0, 6.0);
        for (got, want) in [
            (turned.x0, expected.x0),
            (turned.y0, expected.y0),
            (turned.x1, expected.x1),
            (turned.y1, expected.y1),
        ] {
            assert!((got - want).abs() < 1e-12, "{turned:?}");
        }
        // A turned ellipse's bounds hold its drawn path's.
        let ellipse = Ellipse::new((0.0, 0.0), (4.0, 1.0), 0.6);
        let bounds = ellipse.bounding_box();
        let path = ellipse.to_path(1e-6).bounding_box();
        assert!((bounds.x0 - path.x0).abs() < 1e-5 && (bounds.x1 - path.x1).abs() < 1e-5);
        assert!((bounds.y0 - path.y0).abs() < 1e-5 && (bounds.y1 - path.y1).abs() < 1e-5);
    }

    /// Verifies: REQ-GEOMETRY-3, REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_hostile_ellipse_draws_bounded_segments() {
        for radii in [
            (f64::NAN, 1.0),
            (f64::INFINITY, 1.0),
            (1e300, 1e300),
            (0.0, 0.0),
        ] {
            for tolerance in [0.0, f64::NAN, 1e-300, 1.0] {
                let count = Ellipse::new(Point::ORIGIN, radii, 0.3)
                    .path_elements(tolerance)
                    .count();
                assert!((6..=416).contains(&count), "{radii:?} {tolerance}: {count}");
            }
        }
        let rotated = Ellipse::new(Point::ORIGIN, (1.0, 1.0), f64::NAN);
        assert!(rotated.area().is_nan());
        assert!(rotated.path_elements(0.1).count() <= 416);
    }
}
