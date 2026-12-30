// SPDX-License-Identifier: Apache-2.0

//! The plane geometry through its public face: transforms composed,
//! inverted and applied; paths bounded, measured and reversed; shapes and
//! arcs drawn as Bezier segments within their bounds; and every one of them
//! answering any `f64`, NaN and the infinities among them, without a panic,
//! an endless loop or an unbounded allocation.

use std::f64::consts::PI;

use atomos_geometry::{
    Affine, Arc, BezPath, Circle, Ellipse, PathEl, Point, Rect, RoundedRect, Shape, SvgArc, Vec2,
};
use atomos_testkit::floats::within;
use proptest::prelude::*;

/// A coordinate of a drawing: within a million either way.
fn coordinate() -> impl Strategy<Value = f64> {
    within(-1e6..=1e6)
}

/// Any `f64` at all: every bit pattern, NaN, the infinities, subnormals
/// and the largest among them, half the time; else an ordinary one.
fn hostile() -> impl Strategy<Value = f64> {
    prop_oneof![
        any::<u64>().prop_map(f64::from_bits),
        prop_oneof![
            Just(f64::NAN),
            Just(f64::INFINITY),
            Just(f64::NEG_INFINITY),
            Just(f64::MAX),
            Just(f64::MIN_POSITIVE),
            Just(0.0),
            Just(-0.0),
        ],
        within(-1e3..=1e3),
    ]
}

/// Any transform of coefficients within ten either way, the translation
/// within a thousand.
fn transform() -> impl Strategy<Value = Affine> {
    (
        [
            within(-10.0..=10.0),
            within(-10.0..=10.0),
            within(-10.0..=10.0),
            within(-10.0..=10.0),
        ],
        within(-1e3..=1e3),
        within(-1e3..=1e3),
    )
        .prop_map(|([xx, yx, xy, yy], across, down)| Affine::new([xx, yx, xy, yy, across, down]))
}

/// An invertible transform, its singular values from a tenth to ten: a
/// rotation, an unequal scale, a rotation and a translation.
fn invertible() -> impl Strategy<Value = Affine> {
    (
        within(-PI..=PI),
        within(0.1..=10.0),
        within(0.1..=10.0),
        within(-PI..=PI),
        any::<bool>(),
        within(-1e3..=1e3),
        within(-1e3..=1e3),
    )
        .prop_map(|(turn, sx, sy, then, mirrored, x, y)| {
            let sy = if mirrored { -sy } else { sy };
            Affine::translate((x, y))
                * Affine::rotate(then)
                * Affine::scale_non_uniform(sx, sy)
                * Affine::rotate(turn)
        })
}

/// A drawing element after the first move: a line, a quadratic or a cubic
/// of points within a million.
fn drawing_element() -> impl Strategy<Value = PathEl> {
    let at = || (coordinate(), coordinate()).prop_map(|(x, y)| Point::new(x, y));
    prop_oneof![
        at().prop_map(PathEl::LineTo),
        (at(), at()).prop_map(|(p1, p2)| PathEl::QuadTo(p1, p2)),
        (at(), at(), at()).prop_map(|(p1, p2, p3)| PathEl::CurveTo(p1, p2, p3)),
    ]
}

/// A closed path of one subpath: a move and one to twelve drawing
/// elements, then a close.
fn closed_path() -> impl Strategy<Value = BezPath> {
    (
        coordinate(),
        coordinate(),
        prop::collection::vec(drawing_element(), 1..=12),
    )
        .prop_map(|(x, y, drawn)| {
            let mut path = BezPath::new();
            path.move_to((x, y));
            path.extend(drawn);
            path.close_path();
            path
        })
}

/// The points an element names, its control points among them.
fn named_points(element: PathEl) -> Vec<Point> {
    match element {
        PathEl::MoveTo(p) | PathEl::LineTo(p) => vec![p],
        PathEl::QuadTo(p1, p2) => vec![p1, p2],
        PathEl::CurveTo(p1, p2, p3) => vec![p1, p2, p3],
        PathEl::ClosePath => Vec::new(),
    }
}

/// The distance between two points.
fn apart_by(p: Point, q: Point) -> f64 {
    (p.x - q.x).hypot(p.y - q.y)
}

/// The largest magnitude of `rect`'s edges, and one.
fn magnitude(rect: Rect) -> f64 {
    1.0 + rect
        .x0
        .abs()
        .max(rect.x1.abs())
        .max(rect.y0.abs())
        .max(rect.y1.abs())
}

/// Whether `rect` holds `p`, its edges widened by `slack`.
fn holds(rect: Rect, p: Point, slack: f64) -> bool {
    p.x >= rect.x0 - slack
        && p.x <= rect.x1 + slack
        && p.y >= rect.y0 - slack
        && p.y <= rect.y1 + slack
}

/// The point at `angle` of the ellipse of `radii` about `centre`, its x
/// axis turned by `x_rotation`: the arc's own definition.
fn on_ellipse(centre: Point, radii: Vec2, x_rotation: f64, angle: f64) -> Point {
    let (sin, cos) = angle.sin_cos();
    Affine::translate((centre.x, centre.y))
        * Affine::rotate(x_rotation)
        * Point::new(radii.x * cos, radii.y * sin)
}

/// The end point of the last element of `elements`.
fn last_end(elements: &[PathEl]) -> Option<Point> {
    match elements.last()? {
        PathEl::MoveTo(p) | PathEl::LineTo(p) | PathEl::QuadTo(_, p) | PathEl::CurveTo(_, _, p) => {
            Some(*p)
        }
        PathEl::ClosePath => None,
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-GEOMETRY-1. Technique: property. Oracle: relation.
    #[test]
    fn composition_is_associative(
        first in transform(),
        second in transform(),
        third in transform(),
        across in coordinate(),
        down in coordinate(),
    ) {
        let at = Point::new(across, down);
        let left = ((first * second) * third) * at;
        let right = (first * (second * third)) * at;
        let stepwise = first * (second * (third * at));
        let scale = 1.0 + across.abs().max(down.abs());
        prop_assert!(apart_by(left, right) <= 1e-9 * scale * 1e3, "{left:?} {right:?}");
        prop_assert!(apart_by(left, stepwise) <= 1e-9 * scale * 1e3, "{left:?} {stepwise:?}");
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: property. Oracle: relation.
    #[test]
    fn an_invertible_transform_s_inverse_undoes_it(a in invertible(), across in coordinate(), down in coordinate()) {
        let undone = a.inverse() * a;
        let identity = Affine::IDENTITY.as_coeffs();
        for (got, want) in undone.as_coeffs().into_iter().zip(identity).take(4) {
            prop_assert!((got - want).abs() <= 1e-9, "{undone:?}");
        }
        let at = Point::new(across, down);
        prop_assert!(apart_by(a.inverse() * (a * at), at) <= 1e-6, "{a:?}");
        prop_assert!((a.determinant() * a.inverse().determinant() - 1.0).abs() <= 1e-9);
    }

    /// Verifies: REQ-GEOMETRY-1, REQ-GEOMETRY-2. Technique: property. Oracle: invariant.
    #[test]
    fn a_transformed_path_s_bounds_hold_its_transformed_ends(path in closed_path(), a in transform()) {
        let moved = a * path.clone();
        let bounds = moved.bounding_box();
        let slack = 1e-9 * (bounds.width().abs() + bounds.height().abs() + 1.0);
        for (before, after) in path.elements().iter().zip(moved.elements()) {
            prop_assert_eq!(a * *before, *after);
            let ends = last_end(std::slice::from_ref(after));
            if let Some(end) = ends {
                prop_assert!(holds(bounds, end, slack), "{bounds:?} {end:?}");
            }
        }
        // The rectangle of a path's bounds, transformed, holds the bounds
        // of the transformed path; both lie within the control points'.
        let outer = a.transform_rect_bbox(path.bounding_box());
        for corner in [Point::new(bounds.x0, bounds.y0), Point::new(bounds.x1, bounds.y1)] {
            prop_assert!(holds(outer, corner, slack * 10.0), "{outer:?} {bounds:?}");
        }
        let hull = moved
            .elements()
            .iter()
            .flat_map(|element| named_points(*element))
            .fold(None, |all: Option<Rect>, p| {
                let one = Rect::new(p.x, p.y, p.x, p.y);
                Some(all.map_or(one, |all| all.union(one)))
            });
        if let Some(hull) = hull {
            prop_assert!(holds(hull, Point::new(bounds.x0, bounds.y0), slack));
            prop_assert!(holds(hull, Point::new(bounds.x1, bounds.y1), slack));
        }
    }

    /// Verifies: REQ-GEOMETRY-2. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_path_s_area_changes_sign_under_reversal(path in closed_path()) {
        let area = path.area();
        let reversed = path.reverse_subpaths();
        let scale = 1e-12 * magnitude(path.bounding_box()).powi(2);
        prop_assert!((reversed.area() + area).abs() <= scale, "{area} {}", reversed.area());
        prop_assert_eq!(reversed.reverse_subpaths(), path);
    }

    /// Verifies: REQ-GEOMETRY-1, REQ-GEOMETRY-2. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_transform_scales_a_path_s_area_by_its_determinant(path in closed_path(), a in invertible()) {
        let area = path.area();
        let moved = a * path.clone();
        let scale = 1e-12
            * (magnitude(path.bounding_box()).powi(2) * a.determinant().abs()
                + magnitude(moved.bounding_box()).powi(2));
        let moved = moved.area();
        prop_assert!((moved - area * a.determinant()).abs() <= scale, "{moved} {area}");
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: property. Oracle: specification.
    #[test]
    fn an_arc_s_cubics_end_where_the_arc_ends(
        cx in coordinate(),
        cy in coordinate(),
        rx in within(0.01..=1e4),
        ry in within(0.01..=1e4),
        start in within(-10.0..=10.0),
        sweep in within(-20.0..=20.0),
        x_rotation in within(-PI..=PI),
        tolerance in within(1e-6..=10.0),
    ) {
        let arc = Arc {
            centre: Point::new(cx, cy),
            radii: Vec2::new(rx, ry),
            start_angle: start,
            sweep_angle: sweep,
            x_rotation,
        };
        let elements: Vec<PathEl> = arc.append_iter(tolerance).collect();
        prop_assert!(elements.len() <= 1024);
        prop_assert!(elements.iter().all(|element| matches!(element, PathEl::CurveTo(..))));
        if let Some(end) = last_end(&elements) {
            let expected = on_ellipse(arc.centre, arc.radii, x_rotation, start + sweep);
            let scale = 1e-9 * (1.0 + cx.abs() + cy.abs() + rx + ry);
            prop_assert!(apart_by(end, expected) <= scale, "{end:?} {expected:?}");
        }
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: property. Oracle: specification.
    #[test]
    fn an_endpoint_arc_runs_from_its_start_to_its_end(
        from in (coordinate(), coordinate()),
        to in (coordinate(), coordinate()),
        rx in within(-1e6..=1e6),
        ry in within(-1e6..=1e6),
        x_rotation in within(-10.0..=10.0),
        large_arc in any::<bool>(),
        sweep in any::<bool>(),
    ) {
        let svg = SvgArc {
            from: from.into(),
            to: to.into(),
            radii: Vec2::new(rx, ry),
            x_rotation,
            large_arc,
            sweep,
        };
        if let Some(arc) = Arc::from_svg_arc(&svg) {
            let scale = 1e-6 * (1.0 + from.0.abs() + from.1.abs() + to.0.abs() + to.1.abs());
            let begun = on_ellipse(arc.centre, arc.radii, arc.x_rotation, arc.start_angle);
            prop_assert!(apart_by(begun, svg.from) <= scale, "{begun:?} {arc:?}");
            let elements: Vec<PathEl> = arc.append_iter(0.1).collect();
            let end = last_end(&elements);
            prop_assert!(end.is_some_and(|end| apart_by(end, svg.to) <= scale), "{end:?} {arc:?}");
            prop_assert!(arc.sweep_angle == 0.0 || (arc.sweep_angle > 0.0) == sweep, "{arc:?}");
        } else {
            prop_assert!(svg.from == svg.to || rx.abs() <= 1e-5 || ry.abs() <= 1e-5);
        }
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: property. Oracle: specification.
    #[test]
    fn a_shape_s_path_lies_within_its_bounds(
        cx in coordinate(),
        cy in coordinate(),
        rx in within(0.0..=1e4),
        ry in within(0.0..=1e4),
        x_rotation in within(-PI..=PI),
        tolerance in within(1e-6..=10.0),
    ) {
        let shapes: [(Rect, f64, BezPath); 3] = [
            {
                let circle = Circle::new((cx, cy), rx);
                (circle.bounding_box(), circle.area(), circle.to_path(tolerance))
            },
            {
                let ellipse = Ellipse::new((cx, cy), (rx, ry), x_rotation);
                (ellipse.bounding_box(), ellipse.area(), ellipse.to_path(tolerance))
            },
            {
                let rounded = RoundedRect::from_rect(Rect::new(cx, cy, cx + rx, cy + ry), rx.min(ry) / 3.0);
                (rounded.bounding_box(), rounded.area(), rounded.to_path(tolerance))
            },
        ];
        for (bounds, area, path) in shapes {
            let drawn = path.bounding_box();
            let slack = tolerance + 1e-9 * (1.0 + cx.abs() + cy.abs() + rx + ry);
            prop_assert!(holds(bounds, Point::new(drawn.x0, drawn.y0), slack), "{bounds:?} {drawn:?}");
            prop_assert!(holds(bounds, Point::new(drawn.x1, drawn.y1), slack), "{bounds:?} {drawn:?}");
            // The drawn area is the shape's within the tolerance along its
            // perimeter, less than 8 times its larger radius around.
            // Rounding adds its share of the products of coordinates.
            let perimeter = 8.0 * (rx + ry) + 1.0;
            let rounding = 1e-12 * (1.0 + cx.abs() + cy.abs() + rx + ry).powi(2);
            let error = (path.area().abs() - area).abs();
            prop_assert!(error <= tolerance * perimeter + rounding, "{area} {}", path.area());
        }
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: property, fault-injection. Oracle: specification.
    #[test]
    fn any_float_draws_a_shape_in_bounded_elements(
        values in prop::array::uniform8(hostile()),
    ) {
        let [x, y, rx, ry, angle, sweep, tolerance, radius] = values;
        let circle = Circle::new((x, y), rx).path_elements(tolerance).count();
        prop_assert!(circle <= 416);
        let ellipse = Ellipse::new((x, y), (rx, ry), angle).path_elements(tolerance).count();
        prop_assert!(ellipse <= 416);
        let rounded = RoundedRect::from_rect(Rect::new(x, y, rx, ry), radius).path_elements(tolerance).count();
        prop_assert!(rounded <= 5 + 4 * 104);
        let arc = Arc { centre: Point::new(x, y), radii: Vec2::new(rx, ry), start_angle: angle, sweep_angle: sweep, x_rotation: radius };
        prop_assert!(arc.append_iter(tolerance).count() <= 1024);
        let svg = SvgArc { from: Point::new(x, y), to: Point::new(rx, ry), radii: Vec2::new(angle, sweep), x_rotation: radius, large_arc: tolerance > 0.0, sweep: tolerance < 1.0 };
        if let Some(arc) = Arc::from_svg_arc(&svg) {
            prop_assert!(arc.centre.x.is_finite() && arc.radii.y.is_finite() && arc.sweep_angle.is_finite());
            prop_assert!(arc.append_iter(tolerance).count() <= 1024);
        }
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: property, fault-injection. Oracle: specification.
    #[test]
    fn any_float_transforms_bounds_and_reverses_a_path_without_a_panic(
        coefficients in prop::array::uniform6(hostile()),
        points in prop::collection::vec(prop::array::uniform2(hostile()), 1..=24),
        kinds in prop::collection::vec(0_u8..6, 1..=24),
    ) {
        let affine = Affine::new(coefficients);
        let mut path = BezPath::new();
        let mut at = points.iter().cycle().map(|[x, y]| Point::new(*x, *y));
        for kind in &kinds {
            let mut next = || at.next().unwrap_or(Point::ORIGIN);
            match kind {
                0 => path.move_to(next()),
                1 => path.line_to(next()),
                2 => path.quad_to(next(), next()),
                3 => path.curve_to(next(), next(), next()),
                _ => path.close_path(),
            }
        }
        let moved = affine * path.clone();
        prop_assert_eq!(moved.elements().len(), path.elements().len());
        let _area = moved.area();
        let _bounds = moved.bounding_box();
        let _outer = affine.transform_rect_bbox(path.bounding_box());
        let reversed = path.reverse_subpaths();
        prop_assert!(reversed.elements().len() <= 2 * path.elements().len());
        let _inverse = affine.inverse() * affine;
        let _fixed = affine.to_fixed();
        let _point = affine * Point::new(coefficients[0], coefficients[1]);
    }

    /// Verifies: REQ-GEOMETRY-4. Technique: property. Oracle: relation.
    #[test]
    fn a_fixed_point_transform_comes_back_exactly(fixed in prop::array::uniform6(any::<i32>())) {
        prop_assert_eq!(Affine::from_fixed(fixed).to_fixed(), Some(fixed));
    }
}

/// Verifies: REQ-GEOMETRY-1, REQ-GEOMETRY-3. Technique: scenario. Oracle: specification.
#[test]
fn the_icon_pack_s_calls_draw_as_specified() {
    // As the icon pack draws: shapes to paths, transformed, their bounds
    // joined.
    let mut transform = Affine::IDENTITY;
    transform *= Affine::translate((8.0, 8.0));
    transform *= Affine::rotate_about(PI / 2.0, (0.0, 0.0));
    transform *= Affine::scale(2.0);
    let shapes = [
        Circle::new((1.0, 0.0), 1.0).to_path(0.1),
        Ellipse::new((0.0, 0.0), (2.0, 1.0), 0.0).to_path(0.1),
        RoundedRect::from_rect(Rect::new(-1.0, -1.0, 1.0, 1.0), 0.5).to_path(0.1),
    ];
    let mut all: Option<Rect> = None;
    for shape in shapes {
        let mut path = shape;
        path.apply_affine(transform);
        let bounds = path.bounding_box();
        all = Some(all.map_or(bounds, |all| all.union(bounds)));
    }
    let all = all.unwrap_or_default();
    // Doubled and turned a quarter about the origin, then moved to (8, 8):
    // the ellipse spans 4 across and 8 down about (8, 8), the circle about
    // (8, 10) reaches 12 down, the square spans 6 to 10 both ways.
    for (got, want) in [(all.x0, 6.0), (all.y0, 4.0), (all.x1, 10.0), (all.y1, 12.0)] {
        assert!((got - want).abs() < 1e-3, "{all:?}");
    }
    assert!((all.width() - 4.0).abs() < 1e-3 && (all.height() - 8.0).abs() < 1e-3);
    assert!(
        apart_by(all.centre(), Point::new(8.0, 8.0)) < 1e-3,
        "{all:?}"
    );
    let bounds =
        Affine::scale_non_uniform(2.0, -1.0).transform_rect_bbox(Rect::new(0.0, 0.0, 1.0, 1.0));
    assert_eq!(bounds, Rect::new(0.0, -1.0, 2.0, 0.0));
}
