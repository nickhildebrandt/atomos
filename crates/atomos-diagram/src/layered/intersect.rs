// SPDX-License-Identifier: Apache-2.0

//! Where an edge meets a node: the point at which the ray from the centre
//! of a node's box towards another point leaves the box. The layout ends
//! every edge there, on the side of the box that faces the edge's next
//! point, so that an edge is drawn up to its node and no further.
//!
//! Adopted, and changed by atomos, from dagre's `src/layout/intersect.rs`
//! (the crate's `ATTRIBUTION.md`), its rectangle alone: atomos draws every
//! node as a rectangle, so the clipping to an ellipse's and a polygon's
//! outline, which dagre-rs added for renderers that draw other shapes, is
//! not taken.

use crate::layered::labels::Point;

/// Where the ray from `centre` towards `point` leaves the axis-aligned box
/// of `width` by `height` centred on `centre`; `centre` itself where
/// `point` is the centre, which no ray leaves from.
pub(crate) fn intersect_rect(centre: &Point, width: f64, height: f64, point: &Point) -> Point {
    let dx = point.x - centre.x;
    let dy = point.y - centre.y;
    if dx == 0.0 && dy == 0.0 {
        return Point::new(centre.x, centre.y);
    }
    let mut half_width = width / 2.0;
    let mut half_height = height / 2.0;
    // The ray leaves through the top or the bottom where it is steeper
    // than the box's diagonal, and through a side otherwise.
    let (offset_x, offset_y) = if dy.abs() * half_width > dx.abs() * half_height {
        if dy < 0.0 {
            half_height = -half_height;
        }
        // Steeper than the diagonal, the ray is not level with the centre:
        // `dy` is not nought.
        (half_height * dx / dy, half_height)
    } else {
        if dx < 0.0 {
            half_width = -half_width;
        }
        // A box of no width, met straight from above or below: the ray
        // leaves at the centre's height.
        let offset_y = if dx == 0.0 { 0.0 } else { half_width * dy / dx };
        (half_width, offset_y)
    };
    Point::new(centre.x + offset_x, centre.y + offset_y)
}

#[cfg(test)]
mod tests {
    use super::intersect_rect;
    use crate::layered::labels::Point;

    /// The box of 100 by 100 at the origin.
    fn square(x: f64, y: f64) -> Point {
        intersect_rect(&Point::new(0.0, 0.0), 100.0, 100.0, &Point::new(x, y))
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_ray_upwards_leaves_through_the_top() {
        assert_eq!(square(0.0, -200.0), Point::new(0.0, -50.0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_ray_to_the_right_leaves_through_the_right_side() {
        assert_eq!(square(200.0, 0.0), Point::new(50.0, 0.0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_ray_downwards_leaves_through_the_bottom() {
        assert_eq!(square(0.0, 200.0), Point::new(0.0, 50.0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_ray_to_the_left_leaves_through_the_left_side() {
        assert_eq!(square(-200.0, 0.0), Point::new(-50.0, 0.0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_wide_box_is_left_through_the_side_the_ray_meets() {
        let centre = Point::new(0.0, 0.0);
        assert_eq!(
            intersect_rect(&centre, 100.0, 60.0, &Point::new(200.0, 0.0)),
            Point::new(50.0, 0.0)
        );
        assert_eq!(
            intersect_rect(&centre, 100.0, 60.0, &Point::new(0.0, -200.0)),
            Point::new(0.0, -30.0)
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: property. Oracle: reference.
    #[test]
    fn every_ray_leaves_on_the_border_along_its_own_slope() {
        let centre = Point::new(0.0, 0.0);
        for (x, y) in [
            (2.0, 6.0),
            (2.0, -6.0),
            (6.0, 2.0),
            (-6.0, 2.0),
            (5.0, 0.0),
            (0.0, 5.0),
        ] {
            let point = Point::new(x, y);
            let cross = intersect_rect(&centre, 1.0, 1.0, &point);
            assert!(
                (cross.x.abs() - 0.5).abs() < 0.01 || (cross.y.abs() - 0.5).abs() < 0.01,
                "({x}, {y}) leaves at ({}, {}), not on the border",
                cross.x,
                cross.y
            );
            assert!(
                (cross.x * y - cross.y * x).abs() < 0.01,
                "({x}, {y}) leaves at ({}, {}), off its ray",
                cross.x,
                cross.y
            );
        }
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_point_at_the_centre_gives_the_centre() {
        assert_eq!(
            intersect_rect(&Point::new(5.0, 7.0), 100.0, 60.0, &Point::new(5.0, 7.0)),
            Point::new(5.0, 7.0)
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    fn a_box_of_no_width_is_met_at_its_centre_from_above() {
        assert_eq!(
            intersect_rect(&Point::new(3.0, 4.0), 0.0, 10.0, &Point::new(3.0, -20.0)),
            Point::new(3.0, 4.0)
        );
    }
}
