// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/arc.rs` and the endpoint arcs of its
// `src/svg.rs` by the Kurbo Authors, under the Apache-2.0 or MIT licence
// (ATTRIBUTION.md; kurbo's SVG arcs are adapted in turn from lyon's);
// trimmed to what atomos calls, `center` named `centre`. The bound on the
// segments of an arc and on the tolerance it is drawn within, and an
// endpoint arc of no finite centre taken as a line, are atomos's own.

//! An elliptical arc, SVG's endpoint arc, and their cubic Bezier segments.

use std::f64::consts::{FRAC_PI_2, PI};

use crate::{PathEl, Point, Vec2};

/// The most cubic segments one arc is drawn with: some two and a half turns
/// at the finest tolerance an arc is drawn to (414 segments a turn, below).
const ARC_SEGMENTS_MAX: f64 = 1024.0;

/// The largest ratio of a radius to a tolerance an arc is drawn to: 2^52.
/// A finer tolerance lies below the rounding of the arc's own points, and
/// is taken as this; at it a whole turn takes 414 segments.
const RADIUS_OVER_TOLERANCE_MAX: f64 = 1.0 / f64::EPSILON;

/// `radius / tolerance`, at most [`RADIUS_OVER_TOLERANCE_MAX`]; a tolerance
/// of nought, below nought or NaN, or a radius of NaN, is taken as the
/// finest.
pub(crate) fn radius_over_tolerance(radius: f64, tolerance: f64) -> f64 {
    if tolerance > 0.0 {
        (radius / tolerance).min(RADIUS_OVER_TOLERANCE_MAX)
    } else {
        RADIUS_OVER_TOLERANCE_MAX
    }
}

/// The cubic segments a turn of an ellipse of `radius_over_tolerance` is
/// divided into, before rounding up: kurbo's empirical bound, within which
/// the error of a quarter is slightly underestimated.
pub(crate) fn turn_divisions(radius_over_tolerance: f64) -> f64 {
    (1.1163 * radius_over_tolerance).powf(1.0 / 6.0)
}

/// An arc of an ellipse.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Arc {
    /// The centre of the ellipse.
    pub centre: Point,
    /// The radii: `x` along the ellipse's own x axis, after `x_rotation`,
    /// and `y` across it.
    pub radii: Vec2,
    /// The angle, in radians, the arc starts at.
    pub start_angle: f64,
    /// The angle, in radians, the arc sweeps from its start: positive from
    /// the x axis towards the y axis.
    pub sweep_angle: f64,
    /// The angle, in radians, the ellipse's x axis is turned by.
    pub x_rotation: f64,
}

/// An arc as SVG's path data writes it: by its end points, its radii, the
/// turn of its x axis and two flags (SVG 1.1 appendix F.6).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SvgArc {
    /// The start point.
    pub from: Point,
    /// The end point.
    pub to: Point,
    /// The radii: `x` along the ellipse's own x axis, after `x_rotation`,
    /// and `y` across it.
    pub radii: Vec2,
    /// The angle, in radians, the ellipse's x axis is turned by.
    pub x_rotation: f64,
    /// Whether the arc sweeps more than half a turn.
    pub large_arc: bool,
    /// Whether the arc runs towards positive angles.
    pub sweep: bool,
}

impl Arc {
    /// The arc of the ellipse about `centre` of `radii`, its x axis turned by
    /// `x_rotation`, from `start_angle` through `sweep_angle`.
    pub(crate) fn new(
        centre: impl Into<Point>,
        radii: impl Into<Vec2>,
        start_angle: f64,
        sweep_angle: f64,
        x_rotation: f64,
    ) -> Self {
        Self {
            centre: centre.into(),
            radii: radii.into(),
            start_angle,
            sweep_angle,
            x_rotation,
        }
    }

    /// The arc SVG's endpoint arc `arc` stands for (SVG 1.1 F.6.5 and
    /// F.6.6, its radii scaled up where they cannot reach from one end to
    /// the other); `None` where it is a straight line -- a radius within
    /// 1e-5 of nought, its ends the same -- or where no finite arc meets
    /// it, as one of infinite radii, which SVG draws as a line too.
    #[must_use]
    pub fn from_svg_arc(arc: &SvgArc) -> Option<Arc> {
        if arc.radii.x.abs() <= 1e-5 || arc.radii.y.abs() <= 1e-5 || arc.from == arc.to {
            return None;
        }
        let mut rx = arc.radii.x.abs();
        let mut ry = arc.radii.y.abs();
        // The rotation the centre is found by is the one the arc keeps, so
        // that its ends are where the centre puts them for any angle.
        let x_rotation = arc.x_rotation % (2.0 * PI);
        let (sin_phi, cos_phi) = x_rotation.sin_cos();
        let half_chord = (arc.from - arc.to) * 0.5;
        let middle = arc.from.midpoint(arc.to);
        // F.6.5.1
        let p = Vec2::new(
            cos_phi * half_chord.x + sin_phi * half_chord.y,
            -sin_phi * half_chord.x + cos_phi * half_chord.y,
        );
        // F.6.6.2: radii too small to join the ends are scaled up.
        let rf = p.x * p.x / (rx * rx) + p.y * p.y / (ry * ry);
        if rf > 1.0 {
            let scale = rf.sqrt();
            rx *= scale;
            ry *= scale;
        }
        let rxry = rx * ry;
        let rxpy = rx * p.y;
        let rypx = ry * p.x;
        let sum_of_sq = rxpy * rxpy + rypx * rypx;
        // F.6.5.2: the centre in the ellipse's own axes.
        let sign = if arc.large_arc == arc.sweep {
            -1.0
        } else {
            1.0
        };
        let coe = sign * ((rxry * rxry - sum_of_sq) / sum_of_sq).abs().sqrt();
        let own = Vec2::new(coe * rxpy / ry, -coe * rypx / rx);
        // F.6.5.3
        let centre = Point::new(
            cos_phi * own.x - sin_phi * own.y + middle.x,
            sin_phi * own.x + cos_phi * own.y + middle.y,
        );
        let start_v = Vec2::new((p.x - own.x) / rx, (p.y - own.y) / ry);
        let end_v = Vec2::new((-p.x - own.x) / rx, (-p.y - own.y) / ry);
        let start_angle = start_v.atan2();
        let mut sweep_angle = (end_v.atan2() - start_angle) % (2.0 * PI);
        if arc.sweep && sweep_angle < 0.0 {
            sweep_angle += 2.0 * PI;
        } else if !arc.sweep && sweep_angle > 0.0 {
            sweep_angle -= 2.0 * PI;
        }
        let finite = [centre.x, centre.y, rx, ry, start_angle, sweep_angle]
            .iter()
            .all(|value| value.is_finite());
        finite.then_some(Arc {
            centre,
            radii: Vec2::new(rx, ry),
            start_angle,
            sweep_angle,
            x_rotation,
        })
    }

    /// The arc's cubic Bezier segments, within `tolerance`, as elements to
    /// append to a path whose current point is the arc's start.
    ///
    /// A turn takes `ceil((1.1163 r / tolerance)^(1/6))` segments, at
    /// least 4, `r` the larger radius; the ratio `r / tolerance` is taken
    /// at most 2^52 (a tolerance of nought, below nought or NaN as that),
    /// and an arc at most 1,024 segments, so that a sweep of many turns is
    /// drawn in segments of more than a quarter turn each, beyond the
    /// tolerance, rather than in unbounded many. An arc of no sweep, or of
    /// a NaN one, has none.
    pub fn append_iter(&self, tolerance: f64) -> impl Iterator<Item = PathEl> + use<> {
        self.cubics(tolerance)
            .map(|(p1, p2, p3)| PathEl::CurveTo(p1, p2, p3))
    }

    /// The arc's cubic Bezier segments as [`Arc::append_iter`] draws them,
    /// each its two control points and its end.
    fn cubics(&self, tolerance: f64) -> ArcAppendIter {
        let sign = self.sweep_angle.signum();
        let ratio = radius_over_tolerance(self.radii.x.abs().max(self.radii.y.abs()), tolerance);
        let per_turn = turn_divisions(ratio).max(3.999_999);
        let n = (per_turn * self.sweep_angle.abs() * (1.0 / (2.0 * PI))).ceil();
        let n = if n >= 1.0 {
            n.min(ARC_SEGMENTS_MAX)
        } else {
            0.0
        };
        let angle_step = self.sweep_angle / n;
        let arm_len = (4.0 / 3.0) * (0.25 * angle_step).abs().tan() * sign;
        ArcAppendIter {
            index: 0,
            count: whole(n),
            centre: self.centre,
            radii: self.radii,
            x_rotation: self.x_rotation,
            arm_len,
            angle_step,
            p0: sample_ellipse(self.radii, self.x_rotation, self.start_angle),
            angle0: self.start_angle,
        }
    }

    /// The arc's cubic Bezier segments, within `tolerance`, each handed to
    /// `p` as its two control points and its end.
    pub(crate) fn to_cubic_beziers(self, tolerance: f64, mut p: impl FnMut(Point, Point, Point)) {
        for (p1, p2, p3) in self.cubics(tolerance) {
            p(p1, p2, p3);
        }
    }
}

/// `n`, a whole number from 0 to [`ARC_SEGMENTS_MAX`], as a count.
pub(crate) fn whole(n: f64) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number from 0 to 1,024"
    )]
    let count = n as u32;
    count
}

/// The cubic segments of an arc, one at a time.
struct ArcAppendIter {
    /// How many segments are made.
    index: u32,
    /// How many segments to make.
    count: u32,
    /// The ellipse's centre.
    centre: Point,
    /// Its radii.
    radii: Vec2,
    /// The turn of its x axis.
    x_rotation: f64,
    /// The length of a segment's handles, over the radius.
    arm_len: f64,
    /// The angle each segment sweeps.
    angle_step: f64,
    /// The next segment's start, from the centre.
    p0: Vec2,
    /// The next segment's start angle.
    angle0: f64,
}

impl Iterator for ArcAppendIter {
    type Item = (Point, Point, Point);

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count {
            return None;
        }
        let angle1 = self.angle0 + self.angle_step;
        let p0 = self.p0;
        let p1 = p0
            + self.arm_len * sample_ellipse(self.radii, self.x_rotation, self.angle0 + FRAC_PI_2);
        let p3 = sample_ellipse(self.radii, self.x_rotation, angle1);
        let p2 =
            p3 - self.arm_len * sample_ellipse(self.radii, self.x_rotation, angle1 + FRAC_PI_2);
        self.angle0 = angle1;
        self.p0 = p3;
        self.index += 1;
        Some((self.centre + p1, self.centre + p2, self.centre + p3))
    }
}

/// The point at `angle` of the ellipse of `radii` about the origin, its x
/// axis turned by `x_rotation`.
pub(crate) fn sample_ellipse(radii: Vec2, x_rotation: f64, angle: f64) -> Vec2 {
    let (angle_sin, angle_cos) = angle.sin_cos();
    let u = radii.x * angle_cos;
    let v = radii.y * angle_sin;
    let (rotation_sin, rotation_cos) = x_rotation.sin_cos();
    Vec2::new(
        u * rotation_cos - v * rotation_sin,
        u * rotation_sin + v * rotation_cos,
    )
}

#[cfg(test)]
mod tests {
    use std::f64::consts::{FRAC_PI_2, PI};

    use super::{Arc, SvgArc, radius_over_tolerance, sample_ellipse, turn_divisions};
    use crate::param_curve::ParamCurveArclen;
    use crate::{BezPath, PathEl, Point, Shape, Vec2};

    /// The end point of `arc`, from its centre and angles.
    fn arc_end(arc: &Arc) -> Point {
        arc.centre + sample_ellipse(arc.radii, arc.x_rotation, arc.start_angle + arc.sweep_angle)
    }

    /// The end point of the last of `elements`.
    fn last_point(elements: &[PathEl]) -> Option<Point> {
        elements.last().and_then(PathEl::end_point)
    }

    mod segments {
        use super::{Arc, FRAC_PI_2, PI, PathEl, Point, Vec2, arc_end, last_point, sample_ellipse};
        use crate::CubicBez;
        use crate::param_curve::ParamCurve;

        /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
        #[test]
        fn a_quarter_circle_is_one_cubic_of_kurbo_s_handles() {
            let arc = Arc::new((1.0, 2.0), (1.0, 1.0), 0.0, FRAC_PI_2, 0.0);
            let elements: Vec<PathEl> = arc.append_iter(0.1).collect();
            let arm = 4.0 / 3.0 * (FRAC_PI_2 / 4.0).tan();
            let close = |p: Point, x: f64, y: f64| (p - Point::new(x, y)).hypot() < 1e-15;
            assert!(
                matches!(
                    elements[..],
                    [PathEl::CurveTo(p1, p2, p3)]
                        if close(p1, 2.0, 2.0 + arm) && close(p2, 1.0 + arm, 3.0) && close(p3, 1.0, 3.0)
                ),
                "{elements:?}"
            );
        }

        /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
        #[test]
        fn an_arc_ends_at_its_end_and_stays_within_the_tolerance() {
            let (radii, rotation) = (Vec2::new(40.0, 15.0), 0.7f64);
            let (sin, cos) = (-rotation).sin_cos();
            for (sweep, tolerance) in [(PI, 0.1), (-1.5 * PI, 1e-3), (2.0 * PI, 1e-6)] {
                let arc = Arc::new((3.0, -2.0), radii, 0.3, sweep, rotation);
                let mut drawn = Vec::new();
                arc.to_cubic_beziers(tolerance, |p1, p2, p3| drawn.push((p1, p2, p3)));
                let elements: Vec<PathEl> = arc.append_iter(tolerance).collect();
                assert_eq!(elements.len(), drawn.len());
                let end = last_point(&elements).unwrap_or(Point::ORIGIN);
                assert!((end - arc_end(&arc)).hypot() < 1e-9, "{sweep}");
                // Each cubic lies on the ellipse within the tolerance: its
                // points' distance from the centre, unrotated and scaled to
                // the unit circle, against 1, times the larger radius bounds
                // their distance from the ellipse.
                let mut from = arc.centre + sample_ellipse(radii, rotation, 0.3);
                for (p1, p2, p3) in drawn {
                    let cubic = CubicBez::new(from, p1, p2, p3);
                    for step in 1..16 {
                        let local = cubic.eval(f64::from(step) / 16.0) - arc.centre;
                        let unrotated =
                            Vec2::new(local.x * cos - local.y * sin, local.x * sin + local.y * cos);
                        let radius = Vec2::new(unrotated.x / 40.0, unrotated.y / 15.0).hypot();
                        assert!(
                            ((radius - 1.0) * 40.0).abs() < tolerance,
                            "{sweep} {tolerance}"
                        );
                    }
                    from = p3;
                }
            }
        }

        /// Verifies: REQ-GEOMETRY-3, REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
        #[test]
        fn an_arc_s_segments_are_bounded_whatever_its_sweep_or_tolerance() {
            let count = |sweep: f64, tolerance: f64| {
                Arc::new(Point::ORIGIN, (1e3, 1e3), 0.0, sweep, 0.0)
                    .append_iter(tolerance)
                    .count()
            };
            // A turn at the finest tolerance: 414 segments.
            assert_eq!(count(2.0 * PI, 0.0), 414);
            assert_eq!(count(2.0 * PI, 1e-300), 414);
            assert_eq!(count(2.0 * PI, -1.0), 414);
            assert_eq!(count(2.0 * PI, f64::NAN), 414);
            // Many turns, or an infinite sweep: the cap.
            assert_eq!(count(1e300, 0.1), 1024);
            assert_eq!(count(f64::INFINITY, 0.1), 1024);
            // No sweep, or a NaN one: none.
            assert_eq!(count(0.0, 0.1), 0);
            assert_eq!(count(f64::NAN, 0.1), 0);
            // A coarse tolerance: four a turn, at least.
            assert_eq!(count(2.0 * PI, 1e9), 4);
            assert_eq!(count(2.0 * PI, f64::INFINITY), 4);
            let huge = Arc::new(Point::ORIGIN, (1.0, 1.0), 0.0, 1e300, 0.0);
            assert!(
                huge.append_iter(0.1)
                    .all(|element| matches!(element, PathEl::CurveTo(..)))
            );
        }

        /// Verifies: REQ-GEOMETRY-8. Technique: partition. Oracle: specification.
        #[test]
        fn an_arc_of_nan_or_infinite_radii_draws_its_bounded_segments() {
            let nan = Arc::new(Point::ORIGIN, (f64::NAN, f64::NAN), 0.0, PI, 0.0);
            assert_eq!(nan.append_iter(0.1).count(), 207);
            let infinite = Arc::new(Point::ORIGIN, (f64::INFINITY, 1.0), 0.0, PI, 0.0);
            assert_eq!(infinite.append_iter(0.1).count(), 207);
            // One NaN radius is passed over for the other.
            let half_nan = Arc::new(Point::ORIGIN, (f64::NAN, 1e3), 0.0, PI, 0.0);
            assert_eq!(half_nan.append_iter(0.1).count(), 3);
        }
    }

    mod endpoint {
        use super::{
            Arc, BezPath, ParamCurveArclen, PathEl, Point, Shape, SvgArc, Vec2, arc_end,
            sample_ellipse,
        };

        /// SVG's arc from `from` to `to` of `radii`.
        fn svg_arc(
            from: (f64, f64),
            to: (f64, f64),
            radii: (f64, f64),
            large_arc: bool,
            sweep: bool,
        ) -> SvgArc {
            SvgArc {
                from: from.into(),
                to: to.into(),
                radii: radii.into(),
                x_rotation: 0.0,
                large_arc,
                sweep,
            }
        }

        /// Ported from kurbo's `svg::tests::test_parse_svg_arc_pie` (its
        /// regression of kurbo issue 51), written without the SVG reader:
        /// `M 100 100 h 25 a 25 25 0 1 0 -25 25 z`.
        ///
        /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: reference (kurbo 0.13.2's figures of the same path).
        #[test]
        fn a_pie_s_area_and_perimeter_are_kurbo_s() {
            let arc = Arc::from_svg_arc(&svg_arc(
                (125.0, 100.0),
                (100.0, 125.0),
                (25.0, 25.0),
                true,
                false,
            ));
            let arc = arc.expect("an arc");
            let mut path = BezPath::new();
            path.move_to((100.0, 100.0));
            path.line_to((125.0, 100.0));
            path.extend(arc.append_iter(0.1));
            path.close_path();
            assert_eq!(path.area().round(), -1473.0);
            let perimeter: f64 = path.segments().map(|segment| segment.arclen(1e-6)).sum();
            assert_eq!(perimeter.round(), 168.0);
        }

        /// Ported from kurbo's `svg::tests::test_parse_svg_arc`: `M 100 100
        /// A 25 25 0 1 0 -25 25 z`, whose radii are too small and are scaled
        /// up.
        ///
        /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
        #[test]
        fn radii_too_small_to_join_the_ends_are_scaled_up() {
            let arc = Arc::from_svg_arc(&svg_arc(
                (100.0, 100.0),
                (-25.0, 25.0),
                (25.0, 25.0),
                true,
                false,
            ));
            let arc = arc.expect("an arc");
            // Half the distance of the ends, 72.886..., is the radius, and
            // their midpoint the centre: a half turn.
            let half = (125.0f64).hypot(75.0) / 2.0;
            // The centre is the square root of a rounding away from it.
            assert!((arc.radii - Vec2::new(half, half)).hypot() < 1e-9);
            assert!((arc.centre - Point::new(37.5, 62.5)).hypot() < 1e-5);
            assert!((arc.sweep_angle.abs() - std::f64::consts::PI).abs() < 1e-6);
            assert!((arc_end(&arc) - Point::new(-25.0, 25.0)).hypot() < 1e-5);
            let mut path = BezPath::new();
            path.move_to((100.0, 100.0));
            path.extend(arc.append_iter(0.1));
            path.close_path();
            assert_eq!(path.segments().count(), 3);
        }

        /// Verifies: REQ-GEOMETRY-3. Technique: decision-table. Oracle: specification.
        #[test]
        fn the_flags_choose_one_of_the_four_arcs() {
            // A unit circle's arcs from (1, 0) to (0, 1): the short ones a
            // quarter turn, the large ones three quarters, positive with
            // the sweep flag; the centre (0, 0) or (1, 1).
            for (large_arc, sweep, angle, centre) in [
                (false, true, 0.5, (0.0, 0.0)),
                (false, false, -0.5, (1.0, 1.0)),
                (true, true, 1.5, (1.0, 1.0)),
                (true, false, -1.5, (0.0, 0.0)),
            ] {
                let arc = Arc::from_svg_arc(&svg_arc(
                    (1.0, 0.0),
                    (0.0, 1.0),
                    (1.0, 1.0),
                    large_arc,
                    sweep,
                ));
                let arc = arc.expect("an arc");
                assert!(
                    (arc.sweep_angle - angle * std::f64::consts::PI).abs() < 1e-9,
                    "{arc:?}"
                );
                assert!((arc.centre - Point::from(centre)).hypot() < 1e-9, "{arc:?}");
                let last = arc.append_iter(0.01).last();
                assert!(
                    matches!(last, Some(PathEl::CurveTo(_, _, end)) if (end - Point::new(0.0, 1.0)).hypot() < 1e-9)
                );
            }
        }

        /// Verifies: REQ-GEOMETRY-3. Technique: boundary (a rotation of 1e20, far past a turn). Oracle: specification (the arc ends where SVG's endpoint arc ends, its rotation taken modulo a turn once, for its centre and its points alike).
        #[test]
        fn an_arc_turned_past_many_turns_still_meets_its_ends() {
            let turned = SvgArc {
                x_rotation: 1e20,
                ..svg_arc((0.0, 0.0), (10.0, 0.0), (5.0, 3.0), false, true)
            };
            let arc = Arc::from_svg_arc(&turned).expect("an arc");
            assert!(arc.x_rotation.abs() < 2.0 * std::f64::consts::PI);
            let start = arc.centre + sample_ellipse(arc.radii, arc.x_rotation, arc.start_angle);
            assert!((start - Point::new(0.0, 0.0)).hypot() < 1e-9, "{arc:?}");
            assert!(
                (arc_end(&arc) - Point::new(10.0, 0.0)).hypot() < 1e-9,
                "{arc:?}"
            );
        }

        /// Verifies: REQ-GEOMETRY-3, REQ-GEOMETRY-8. Technique: boundary, partition. Oracle: specification.
        #[test]
        fn a_straight_or_unreachable_endpoint_arc_is_a_line() {
            let line = |radii: (f64, f64), to: (f64, f64)| {
                Arc::from_svg_arc(&svg_arc((1.0, 0.0), to, radii, false, true))
            };
            assert_eq!(line((1e-5, 1.0), (0.0, 1.0)), None);
            assert_eq!(line((1.0, -1e-5), (0.0, 1.0)), None);
            assert_eq!(line((1.0, 1.0), (1.0, 0.0)), None);
            assert_eq!(line((f64::INFINITY, 1.0), (0.0, 1.0)), None);
            assert_eq!(line((f64::NAN, 1.0), (0.0, 1.0)), None);
            assert_eq!(line((1.0, 1.0), (f64::NAN, 1.0)), None);
            assert_eq!(line((1.0, 1.0), (1e308, -1e308)), None);
            let turned = SvgArc {
                x_rotation: f64::INFINITY,
                ..svg_arc((1.0, 0.0), (0.0, 1.0), (1.0, 1.0), false, true)
            };
            assert_eq!(Arc::from_svg_arc(&turned), None);
            // Ends whose half distance squares to nought.
            let underflow = svg_arc((0.0, 0.0), (1e-300, 0.0), (1.0, 1.0), false, true);
            assert_eq!(Arc::from_svg_arc(&underflow), None);
        }
    }

    /// Verifies: REQ-GEOMETRY-3, REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
    #[test]
    fn the_ratio_of_radius_to_tolerance_is_bounded_and_divides_a_turn() {
        assert_eq!(radius_over_tolerance(10.0, 0.5), 20.0);
        assert_eq!(radius_over_tolerance(1e300, 1e-300), 1.0 / f64::EPSILON);
        for tolerance in [0.0, -1.0, f64::NAN] {
            assert_eq!(radius_over_tolerance(1.0, tolerance), 1.0 / f64::EPSILON);
        }
        assert_eq!(radius_over_tolerance(f64::NAN, 1.0), 1.0 / f64::EPSILON);
        assert_eq!(turn_divisions(1.0 / f64::EPSILON).ceil(), 414.0);
    }
}
