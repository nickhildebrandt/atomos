// SPDX-License-Identifier: Apache-2.0

//! Path data made the one geometry's path: each command's numbers
//! resolved against the current point, as SVG 2's path data says it
//! (section 9.3), into atomos-geometry's [`BezPath`].
//!
//! - A relative command's points are offsets from the current point where
//!   the command begins, a relative moveto that begins the data among
//!   them, from the origin.
//! - A horizontal or vertical lineto keeps the current point's other
//!   coordinate.
//! - A smooth curve's first control point is the reflection of the
//!   previous command's last control point about the current point where
//!   the previous command is a curve of the same kind -- a curveto or a
//!   smooth curveto before a smooth curveto, a quadratic one or a smooth
//!   quadratic one before a smooth quadratic one -- and the current point
//!   after any other command (sections 9.3.6, 9.3.7 and 9.5.2).
//! - A closepath draws back to its subpath's start, which becomes the
//!   current point; a command other than a moveto after it begins a new
//!   subpath there, which the path says with a move of its own
//!   (section 9.3.3).
//! - An elliptical arc follows the implementation notes (SVG 1.1's
//!   section F.6, SVG 2's appendix B.2): one whose endpoints are the same
//!   point is left out, one with a radius of nought is a straight line
//!   (F.6.2), a radius's sign is dropped, radii too small to reach the
//!   endpoint are scaled up until they do (F.6.6), and the arc is the
//!   geometry's ellipse arc of the centre parameterisation (F.6.5)
//!   converted into cubic Bezier curves within the caller's tolerance,
//!   the last of them ending at the arc's endpoint exactly. Where the
//!   geometry answers no arc -- a radius within 1e-5 of nought, which it
//!   calls straight, or no finite centre -- or a sweep it rounds to
//!   nought, the chord is drawn.
//!
//! Every point the path holds is finite: a command whose point lies past
//! what a double holds -- a sum of relative offsets, a reflection, an
//! arc's centre -- is refused at its byte. The conversion is held to the
//! caller's budget: a work unit spent on each element of the path, which
//! stops it once its request is stale, and the bytes of the elements
//! reserved before the list grows; an arc's cubic curves, however many
//! the tolerance asks for, are made one at a time, each spent and
//! reserved.

use atomos_budget::{Budget, Reservation, Stop};
use atomos_geometry::{Arc, BezPath, PathEl, Point, SvgArc, Vec2};

use crate::path_data::{Coordinates, Pair, Parameters, PathData, pushed};

atomos_error::error! {
    /// Why path data read was not made a path.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Unconvertible {
        /// The tolerance asked for is no finite length above nought.
        #[error("path data: a tolerance of {0} is no finite length above nought")]
        Tolerance(f64),
        /// A command's point lies past what a double holds.
        #[error("path data: the command at byte {offset} draws past what a double holds")]
        Unrepresentable {
            /// The byte the command begins at.
            offset: usize,
        },
        /// The budget refused an element's work or bytes, or the request the
        /// conversion was for is stale.
        #[error("path data is converted only within its budget")]
        Stopped(#[from] Stop),
    }
}

impl PathData {
    /// The commands made the one geometry's path, under `budget`, every
    /// elliptical arc in cubic Bezier curves no farther than `tolerance`
    /// from it; and the reservation that holds the path's bytes of the
    /// budget, for as long as the caller keeps it.
    ///
    /// # Errors
    ///
    /// [`Unconvertible::Tolerance`] where `tolerance` is no finite length
    /// above nought; [`Unconvertible::Unrepresentable`] where a command's
    /// point lies past what a double holds; [`Unconvertible::Stopped`]
    /// where the budget refuses or the request is stale.
    pub fn converted(
        &self,
        tolerance: f64,
        budget: &Budget,
    ) -> Result<(BezPath, Reservation), Unconvertible> {
        if !(tolerance.is_finite() && tolerance > 0.0) {
            return Err(Unconvertible::Tolerance(tolerance));
        }
        budget.check()?;
        let mut pen = Pen {
            budget,
            tolerance,
            elements: Vec::new(),
            reservation: budget.nothing(),
            current: Point::new(0.0, 0.0),
            start: Point::new(0.0, 0.0),
            closed: false,
            offset: 0,
        };
        let mut control = Control::None;
        for command in self.commands() {
            pen.offset = command.offset;
            let current = pen.current;
            let at = |pair: Pair| match command.coordinates {
                Coordinates::Absolute => Point::new(pair.x, pair.y),
                Coordinates::Relative => Point::new(current.x + pair.x, current.y + pair.y),
            };
            control = match command.parameters {
                Parameters::Move { to } => {
                    pen.moved(at(to))?;
                    Control::None
                }
                Parameters::Close => {
                    pen.drawn(PathEl::ClosePath)?;
                    pen.current = pen.start;
                    pen.closed = true;
                    Control::None
                }
                Parameters::Line { to } => {
                    pen.line(at(to))?;
                    Control::None
                }
                Parameters::Horizontal { x } => {
                    pen.line(Point::new(at(Pair { x, y: 0.0 }).x, current.y))?;
                    Control::None
                }
                Parameters::Vertical { y } => {
                    pen.line(Point::new(current.x, at(Pair { x: 0.0, y }).y))?;
                    Control::None
                }
                Parameters::Cubic { first, second, to } => {
                    let second = at(second);
                    pen.drawn(PathEl::CurveTo(at(first), second, at(to)))?;
                    Control::Cubic(second)
                }
                Parameters::SmoothCubic { second, to } => {
                    let first = match control {
                        Control::Cubic(previous) => reflected(previous, current),
                        Control::Quadratic(_) | Control::None => current,
                    };
                    let second = at(second);
                    pen.drawn(PathEl::CurveTo(first, second, at(to)))?;
                    Control::Cubic(second)
                }
                Parameters::Quadratic { control, to } => {
                    let control = at(control);
                    pen.drawn(PathEl::QuadTo(control, at(to)))?;
                    Control::Quadratic(control)
                }
                Parameters::SmoothQuadratic { to } => {
                    let control = match control {
                        Control::Quadratic(previous) => reflected(previous, current),
                        Control::Cubic(_) | Control::None => current,
                    };
                    pen.drawn(PathEl::QuadTo(control, at(to)))?;
                    Control::Quadratic(control)
                }
                Parameters::Arc {
                    radii,
                    rotation,
                    large_arc,
                    sweep,
                    to,
                } => {
                    pen.arc(&SvgArc {
                        from: current,
                        to: at(to),
                        radii: Vec2::new(radii.x.abs(), radii.y.abs()),
                        x_rotation: rotation.to_radians(),
                        large_arc,
                        sweep,
                    })?;
                    Control::None
                }
            };
        }
        // Collected from the list's own iterator, which hands its
        // allocation, the one reserved, on to the path.
        let path: BezPath = pen.elements.into_iter().collect();
        Ok((path, pen.reservation))
    }
}

/// The last control point of the command before, which a smooth curve
/// reflects: a cubic curve's second, a quadratic curve's one, or none
/// after any other command.
#[derive(Debug, Clone, Copy)]
enum Control {
    /// After a curveto or a smooth curveto: its second control point.
    Cubic(Point),
    /// After a quadratic or a smooth quadratic curveto: its control point.
    Quadratic(Point),
    /// After any other command.
    None,
}

/// `point` reflected about `centre`.
fn reflected(point: Point, centre: Point) -> Point {
    Point::new(2.0 * centre.x - point.x, 2.0 * centre.y - point.y)
}

/// The path as it is drawn: its elements and their reservation, and
/// where the pen stands.
struct Pen<'a> {
    /// The budget each element is spent and reserved from.
    budget: &'a Budget,
    /// How far an arc's cubic curves may lie from it.
    tolerance: f64,
    /// The path's elements so far.
    elements: Vec<PathEl>,
    /// The bytes of the elements' capacity.
    reservation: Reservation,
    /// The current point.
    current: Point,
    /// Where the current subpath began.
    start: Point,
    /// Whether a closepath ended the last subpath, so that the next
    /// drawing begins a new one at its start.
    closed: bool,
    /// The byte the command drawn begins at.
    offset: usize,
}

impl Pen<'_> {
    /// `element` added to the path, its work spent and its room reserved;
    /// every point of it finite, or the command refused.
    fn drawn(&mut self, element: PathEl) -> Result<(), Unconvertible> {
        let points = match element {
            PathEl::MoveTo(to) | PathEl::LineTo(to) => [to, to, to],
            PathEl::QuadTo(control, to) => [control, to, to],
            PathEl::CurveTo(first, second, to) => [first, second, to],
            PathEl::ClosePath => [self.start; 3],
        };
        if !points
            .iter()
            .all(|point| point.x.is_finite() && point.y.is_finite())
        {
            return Err(Unconvertible::Unrepresentable {
                offset: self.offset,
            });
        }
        if self.closed && !matches!(element, PathEl::MoveTo(_)) {
            self.closed = false;
            self.drawn(PathEl::MoveTo(self.start))?;
        }
        self.budget.spend(1)?;
        pushed(&mut self.elements, element, &mut self.reservation).map_err(Stop::from)?;
        if let Some(to) = end(element) {
            self.current = to;
        }
        Ok(())
    }

    /// A new subpath begun at `to`.
    fn moved(&mut self, to: Point) -> Result<(), Unconvertible> {
        self.closed = false;
        self.drawn(PathEl::MoveTo(to))?;
        self.start = to;
        Ok(())
    }

    /// A straight line to `to`.
    fn line(&mut self, to: Point) -> Result<(), Unconvertible> {
        self.drawn(PathEl::LineTo(to))
    }

    /// The elliptical arc `arc`, from the current point, as the
    /// implementation notes draw it.
    fn arc(&mut self, arc: &SvgArc) -> Result<(), Unconvertible> {
        if arc.to == arc.from {
            return Ok(());
        }
        // The geometry answers no arc where it calls one straight -- a
        // radius of nought (F.6.2), or within 1e-5 of it -- or where no
        // finite centre meets it: the chord is drawn.
        let Some(centred) = Arc::from_svg_arc(arc) else {
            return self.line(arc.to);
        };
        let before = self.elements.len();
        let mut cubics = centred.append_iter(self.tolerance).peekable();
        while let Some(element) = cubics.next() {
            // The last curve ends at the endpoint as written, exactly, not
            // as the geometry computes it from the centre.
            let element = match (element, cubics.peek()) {
                (PathEl::CurveTo(first, second, _), None) => PathEl::CurveTo(first, second, arc.to),
                (element, _) => element,
            };
            self.drawn(element)?;
        }
        // A sweep the geometry rounds to nought makes no curve: the chord
        // is drawn.
        if self.elements.len() == before {
            return self.line(arc.to);
        }
        Ok(())
    }
}

/// Where `element` leaves the pen: its last point; none for a closepath,
/// which leaves it where its subpath began.
fn end(element: PathEl) -> Option<Point> {
    match element {
        PathEl::MoveTo(to)
        | PathEl::LineTo(to)
        | PathEl::QuadTo(_, to)
        | PathEl::CurveTo(_, _, to) => Some(to),
        PathEl::ClosePath => None,
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use atomos_budget::{Budget, Cancellation, Exhausted, Limits, Resource, Stop};
    use atomos_geometry::{PathEl, Point};

    use super::{Unconvertible, end};
    use crate::read;

    /// The elements `text` converts into within `tolerance`.
    fn converted(text: &str, tolerance: f64) -> Result<Vec<PathEl>, Unconvertible> {
        let unbounded = Budget::new(Limits::UNLIMITED);
        let data = read(text, &unbounded).expect("read");
        data.converted(tolerance, &unbounded)
            .map(|(path, _held)| path.elements().to_vec())
    }

    /// The elements `text` converts into, which holds no arc.
    fn elements_of(text: &str) -> Vec<PathEl> {
        converted(text, 0.1).expect("converted")
    }

    /// A point.
    fn at(x: f64, y: f64) -> Point {
        Point::new(x, y)
    }

    /// The points along `elements`' cubic curves, eight to a curve and
    /// its end, each curve from where the element before ended.
    fn along(elements: &[PathEl]) -> Vec<Point> {
        let mut points = Vec::new();
        let mut from = at(0.0, 0.0);
        for element in elements {
            if let PathEl::CurveTo(first, second, to) = *element {
                for step in 0..=8 {
                    let t = f64::from(step) / 8.0;
                    let rest = 1.0 - t;
                    let weights = [
                        rest * rest * rest,
                        3.0 * rest * rest * t,
                        3.0 * rest * t * t,
                        t * t * t,
                    ];
                    let corners = [from, first, second, to];
                    points.push(at(
                        weights
                            .iter()
                            .zip(corners)
                            .map(|(weight, corner)| weight * corner.x)
                            .sum(),
                        weights
                            .iter()
                            .zip(corners)
                            .map(|(weight, corner)| weight * corner.y)
                            .sum(),
                    ));
                }
            }
            from = end(*element).unwrap_or(from);
        }
        points
    }

    /// Verifies: REQ-SVG-4. Technique: decision-table. Oracle: specification (SVG 2 sections 9.3.2 to 9.3.4: absolute and relative points, the current point's other coordinate kept, a closepath back to its start and a new subpath begun there).
    #[test]
    fn every_command_resolves_against_the_current_point() {
        for (text, elements) in [
            (
                "M1 2 L3 4 l1 1 H10 h-1 V0 v2 Z",
                vec![
                    PathEl::MoveTo(at(1.0, 2.0)),
                    PathEl::LineTo(at(3.0, 4.0)),
                    PathEl::LineTo(at(4.0, 5.0)),
                    PathEl::LineTo(at(10.0, 5.0)),
                    PathEl::LineTo(at(9.0, 5.0)),
                    PathEl::LineTo(at(9.0, 0.0)),
                    PathEl::LineTo(at(9.0, 2.0)),
                    PathEl::ClosePath,
                ],
            ),
            // A relative moveto that begins the data, from the origin;
            // its further pairs relative linetos.
            (
                "m1 2 3 4",
                vec![PathEl::MoveTo(at(1.0, 2.0)), PathEl::LineTo(at(4.0, 6.0))],
            ),
            (
                "M0 0 L2 0 z l1 1 Z M5 5 z",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::LineTo(at(2.0, 0.0)),
                    PathEl::ClosePath,
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::LineTo(at(1.0, 1.0)),
                    PathEl::ClosePath,
                    PathEl::MoveTo(at(5.0, 5.0)),
                    PathEl::ClosePath,
                ],
            ),
            (
                "M1 1 Z Z",
                vec![
                    PathEl::MoveTo(at(1.0, 1.0)),
                    PathEl::ClosePath,
                    PathEl::MoveTo(at(1.0, 1.0)),
                    PathEl::ClosePath,
                ],
            ),
            (
                "M0 0 C1 1 2 2 3 3 z S4 4 5 5",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::CurveTo(at(1.0, 1.0), at(2.0, 2.0), at(3.0, 3.0)),
                    PathEl::ClosePath,
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::CurveTo(at(0.0, 0.0), at(4.0, 4.0), at(5.0, 5.0)),
                ],
            ),
            (
                "M0 0 M1 1",
                vec![PathEl::MoveTo(at(0.0, 0.0)), PathEl::MoveTo(at(1.0, 1.0))],
            ),
            ("", vec![]),
        ] {
            assert_eq!(elements_of(text), elements, "{text:?}");
        }
    }

    /// Verifies: REQ-SVG-4. Technique: decision-table. Oracle: specification (SVG 2 sections 9.3.6, 9.3.7 and 9.5.2: a smooth curve's first control point the reflection of the previous command's last about the current point after a curve of its kind, and the current point after any other command, an arc left out among them).
    #[test]
    fn a_smooth_curve_reflects_only_a_curve_of_its_kind() {
        for (text, elements) in [
            (
                "M0 0 C1 2 3 4 5 6 s7 8 9 10",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::CurveTo(at(1.0, 2.0), at(3.0, 4.0), at(5.0, 6.0)),
                    PathEl::CurveTo(at(7.0, 8.0), at(12.0, 14.0), at(14.0, 16.0)),
                ],
            ),
            (
                "M0 0 L1 1 S2 2 3 3",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::LineTo(at(1.0, 1.0)),
                    PathEl::CurveTo(at(1.0, 1.0), at(2.0, 2.0), at(3.0, 3.0)),
                ],
            ),
            (
                "M0 0 Q1 1 2 0 T4 0 t2 0",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::QuadTo(at(1.0, 1.0), at(2.0, 0.0)),
                    PathEl::QuadTo(at(3.0, -1.0), at(4.0, 0.0)),
                    PathEl::QuadTo(at(5.0, 1.0), at(6.0, 0.0)),
                ],
            ),
            (
                "M0 0 C1 1 2 2 3 3 T4 4",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::CurveTo(at(1.0, 1.0), at(2.0, 2.0), at(3.0, 3.0)),
                    PathEl::QuadTo(at(3.0, 3.0), at(4.0, 4.0)),
                ],
            ),
            (
                "M0 0 Q1 1 2 2 S5 5 6 6",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::QuadTo(at(1.0, 1.0), at(2.0, 2.0)),
                    PathEl::CurveTo(at(2.0, 2.0), at(5.0, 5.0), at(6.0, 6.0)),
                ],
            ),
            // An arc left out is still the command before a smooth curve.
            (
                "M0 0 Q1 1 2 2 a1 1 0 0 0 0 0 T3 3",
                vec![
                    PathEl::MoveTo(at(0.0, 0.0)),
                    PathEl::QuadTo(at(1.0, 1.0), at(2.0, 2.0)),
                    PathEl::QuadTo(at(2.0, 2.0), at(3.0, 3.0)),
                ],
            ),
        ] {
            assert_eq!(elements_of(text), elements, "{text:?}");
        }
    }

    /// Verifies: REQ-SVG-4. Technique: decision-table. Oracle: specification (SVG 1.1 section F.6.2: an arc between one point and itself left out, one with a radius of nought a straight line, a radius's sign dropped).
    #[test]
    fn an_arc_out_of_range_is_left_out_or_straight() {
        let line = vec![PathEl::MoveTo(at(0.0, 0.0)), PathEl::LineTo(at(10.0, 0.0))];
        assert_eq!(elements_of("M0 0 A0 5 0 0 1 10 0"), line);
        assert_eq!(elements_of("M0 0 a5 0 0 0 1 10 0"), line);
        assert_eq!(elements_of("M0 0 a-0 5 0 0 1 10 0"), line);
        assert_eq!(
            elements_of("M3 4 A5 5 0 0 1 3 4 L6 6"),
            vec![PathEl::MoveTo(at(3.0, 4.0)), PathEl::LineTo(at(6.0, 6.0))]
        );
        assert_eq!(
            elements_of("M0 0 A-5 -5 0 0 1 10 0"),
            elements_of("M0 0 A5 5 0 0 1 10 0")
        );
    }

    /// Verifies: REQ-SVG-4. Technique: partition. Oracle: specification (SVG 1.1 sections F.6.5 and F.6.6: radii too small scaled up to a half circle through the endpoints' midpoint, the sweep flag choosing its side; a rotation in degrees; the arc within the tolerance, its endpoint exact).
    #[test]
    fn an_arc_is_its_ellipse_within_the_tolerance() {
        let tolerance = 0.001;
        for (text, to, centre, radii, rotation, through) in [
            // Radii of one, ten apart: scaled to five, a half circle.
            (
                "M0 0 A1 1 0 0 1 10 0",
                at(10.0, 0.0),
                at(5.0, 0.0),
                (5.0, 5.0),
                0.0,
                at(5.0, -5.0),
            ),
            (
                "M0 0 A1 1 0 0 0 10 0",
                at(10.0, 0.0),
                at(5.0, 0.0),
                (5.0, 5.0),
                0.0,
                at(5.0, 5.0),
            ),
            // An ellipse turned a right angle: its x-axis down.
            (
                "M0 0 A10 5 90 0 1 0 20",
                at(0.0, 20.0),
                at(0.0, 10.0),
                (10.0, 5.0),
                90.0,
                at(5.0, 10.0),
            ),
            // Three quarters of a circle, the large arc.
            (
                "M10 0 A10 10 0 1 1 0 -10",
                at(0.0, -10.0),
                at(0.0, 0.0),
                (10.0, 10.0),
                0.0,
                at(-10.0, 0.0),
            ),
        ] {
            let elements = converted(text, tolerance).expect("converted");
            let last = elements.last().copied();
            assert!(
                matches!(last, Some(PathEl::CurveTo(_, _, last_end)) if last_end == to),
                "{text:?} ends at its endpoint exactly: {last:?}"
            );
            let (sin, cos) = f64::to_radians(rotation).sin_cos();
            let points = along(&elements);
            for point in &points {
                let (dx, dy) = (point.x - centre.x, point.y - centre.y);
                let (u, v) = (
                    (dx * cos + dy * sin) / radii.0,
                    (-dx * sin + dy * cos) / radii.1,
                );
                let off = (u.hypot(v) - 1.0).abs() * radii.0.max(radii.1);
                assert!(off <= tolerance, "{text:?}: {point:?} is {off} off");
            }
            let nearest = points
                .iter()
                .map(|point| (point.x - through.x).hypot(point.y - through.y))
                .fold(f64::INFINITY, f64::min);
            assert!(nearest < 1.0, "{text:?} passes {through:?}: {nearest}");
        }
    }

    /// Verifies: REQ-SVG-4. Technique: boundary. Oracle: specification (an arc whose chord is all a double tells of it: its sweep rounds to nought and the chord is drawn, which lies within any tolerance of an arc of a radius of 1e14 over 1e-5).
    #[test]
    fn an_arc_too_flat_for_a_double_is_its_chord() {
        assert_eq!(
            elements_of("M0 0 A1e14 1e14 0 0 1 0.00001 0"),
            vec![
                PathEl::MoveTo(at(0.0, 0.0)),
                PathEl::LineTo(at(0.00001, 0.0))
            ]
        );
    }

    /// Verifies: REQ-SVG-4. Technique: boundary. Oracle: specification (the geometry answers no arc for radii within 1e-5 of nought, which it calls straight, nor for one whose centre a double cannot hold; its chord is drawn: a departure from section F.6.6, which would scale them up, said in the report of block geometryadopt).
    #[test]
    fn an_arc_the_geometry_answers_none_for_is_its_chord() {
        assert_eq!(
            elements_of("M0 0 A0.000001 0.000001 0 0 1 1 0"),
            vec![PathEl::MoveTo(at(0.0, 0.0)), PathEl::LineTo(at(1.0, 0.0))]
        );
        assert_eq!(
            elements_of("M0 0 A1e300 1e300 0 0 1 1e300 0"),
            vec![PathEl::MoveTo(at(0.0, 0.0)), PathEl::LineTo(at(1e300, 0.0))]
        );
    }

    /// Verifies: REQ-SVG-4. Technique: state-transition. Oracle: specification (an arc after a closepath begins its subpath at the start, and ends at its endpoint exactly).
    #[test]
    fn an_arc_after_a_closepath_begins_a_subpath() {
        let elements = converted("M0 0 L1 0 Z A1 1 0 0 1 2 0", 0.1).expect("converted");
        assert_eq!(
            elements[..4],
            [
                PathEl::MoveTo(at(0.0, 0.0)),
                PathEl::LineTo(at(1.0, 0.0)),
                PathEl::ClosePath,
                PathEl::MoveTo(at(0.0, 0.0)),
            ]
        );
        assert!(
            matches!(elements.last(), Some(&PathEl::CurveTo(_, _, end)) if end == at(2.0, 0.0))
        );
        assert!(
            elements[4..]
                .iter()
                .all(|element| matches!(element, PathEl::CurveTo(..)))
        );
    }

    /// Verifies: REQ-SVG-4. Technique: boundary. Oracle: specification (a tolerance is a finite length above nought).
    #[test]
    fn a_tolerance_that_is_no_length_is_refused() {
        for tolerance in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(
                matches!(
                    converted("M0 0", tolerance),
                    Err(Unconvertible::Tolerance(refused)) if refused.to_bits() == tolerance.to_bits()
                ),
                "{tolerance}"
            );
        }
        assert_eq!(
            converted("M0 0", f64::MIN_POSITIVE)
                .expect("converted")
                .len(),
            1
        );
        assert_eq!(
            Unconvertible::Tolerance(0.0).to_string(),
            "path data: a tolerance of 0 is no finite length above nought"
        );
    }

    /// Verifies: REQ-SVG-4, REQ-SVG-5. Technique: boundary. Oracle: specification (every point of the path finite: a sum, a reflection or an arc's centre past a double refused at its command's byte).
    #[test]
    fn a_point_past_a_double_is_refused_at_its_command() {
        for (text, letter) in [
            ("M1e308 0 l1e308 0", 'l'),
            ("M0 0 C0 0 -1e308 0 1e308 0 S0 0 0 0", 'S'),
            ("M0 0 Q-1e308 0 1e308 0 T0 0", 'T'),
            ("M1e308 0 m1e308 0", 'm'),
        ] {
            let offset = text.find(letter).expect("its letter");
            assert_eq!(
                converted(text, 0.1),
                Err(Unconvertible::Unrepresentable { offset }),
                "{text:?}"
            );
        }
        assert_eq!(
            Unconvertible::Unrepresentable { offset: 9 }.to_string(),
            "path data: the command at byte 9 draws past what a double holds"
        );
    }

    /// Verifies: REQ-SVG-3, REQ-SVG-5. Technique: boundary. Oracle: specification (a work unit an element, an arc's every cubic curve among them: as many as the elements made, one fewer stops it; a tolerance that asks for more curves than the budget holds stops, never hangs).
    #[test]
    fn a_work_unit_is_spent_on_each_element() {
        let data = read("M0 0 L1 1 A1 1 0 0 1 3 1", &Budget::new(Limits::UNLIMITED)).expect("read");
        let budget = Budget::new(Limits::UNLIMITED);
        let (path, _held) = data.converted(0.01, &budget).expect("converted");
        let elements = u64::try_from(path.elements().len()).expect("small");
        assert!(elements > 3, "the arc is several curves: {elements}");
        assert_eq!(budget.drawn(Resource::Work), elements);
        let short = Budget::new(Limits {
            bytes: u64::MAX,
            work: elements - 1,
        });
        assert_eq!(
            data.converted(0.01, &short).map(|_| ()),
            Err(Unconvertible::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Work,
                asked: 1,
                available: 0,
            })))
        );
        let endless = Budget::new(Limits {
            bytes: u64::MAX,
            work: 100,
        });
        assert!(matches!(
            data.converted(1e-300, &endless),
            Err(Unconvertible::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Work,
                ..
            })))
        ));
        assert_eq!(
            atomos_error::said(&Unconvertible::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Work,
                asked: 1,
                available: 0,
            }))),
            "path data is converted only within its budget: the budget refused 1 work units: 0 left"
        );
    }

    /// Verifies: REQ-SVG-3. Technique: boundary. Oracle: specification (the elements' bytes reserved before the list grows and held by the reservation handed back; a growth past the bound refused).
    #[test]
    fn the_elements_bytes_are_reserved_before_they_are_held() {
        let eight = u64::try_from(8 * size_of::<PathEl>()).expect("small");
        let unbounded = Budget::new(Limits::UNLIMITED);
        let budget = Budget::new(Limits {
            bytes: eight,
            work: u64::MAX,
        });
        let fits = read("M0 0 1 1 2 2 3 3 4 4 5 5 6 6 7 7", &unbounded).expect("read");
        let (path, held) = fits.converted(0.1, &budget).expect("converted");
        assert_eq!(path.elements().len(), 8);
        assert_eq!(
            (held.bytes(), budget.drawn(Resource::Bytes)),
            (eight, eight)
        );
        drop(held);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
        let over = read("M0 0 1 1 2 2 3 3 4 4 5 5 6 6 7 7 8 8", &unbounded).expect("read");
        assert_eq!(
            over.converted(0.1, &budget).map(|_| ()),
            Err(Unconvertible::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Bytes,
                asked: eight,
                available: 0,
            })))
        );
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// Verifies: REQ-SVG-3. Technique: state-transition. Oracle: specification (a conversion for a stale request stops before its first element).
    #[test]
    fn a_stale_request_stops_the_conversion() {
        let cancellation = Cancellation::new();
        let budget = Budget::new(Limits::UNLIMITED).with_ticket(cancellation.ticket());
        let data = read("M0 0 L1 1", &budget).expect("read");
        assert!(data.converted(0.1, &budget).is_ok());
        cancellation.advance();
        let nothing = read("", &Budget::new(Limits::UNLIMITED)).expect("read");
        for stale in [&nothing, &data] {
            assert!(matches!(
                stale.converted(0.1, &budget),
                Err(Unconvertible::Stopped(Stop::Cancelled(_)))
            ));
        }
    }
}
