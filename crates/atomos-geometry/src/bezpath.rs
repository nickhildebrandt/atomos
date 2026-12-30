// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/bezpath.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what atomos calls.
// A path that does not begin with a move, and a close before any point,
// read without a panic, and the reversal of a subpath written without one,
// are atomos's own.

//! Bezier paths: their elements, their segments, their transform and
//! their reversal.

use std::ops::{Mul, Range};

use crate::param_curve::{
    MAX_EXTREMA, ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveExtrema,
};
use crate::roots::Roots;
use crate::{Affine, CubicBez, Line, Point, QuadBez, Rect, Shape, Vec2};

/// A Bezier path of lines, quadratic and cubic segments, in any number of
/// subpaths.
///
/// A subpath begins with [`PathEl::MoveTo`], draws with the other
/// elements, and may end with [`PathEl::ClosePath`]; the next element after
/// a close begins where the closed subpath began. A path is any list of
/// elements, and every one has a meaning: an element that draws before the
/// first move begins its subpath at the point it draws to, and a close
/// before any point closes nothing.
///
/// ```
/// use atomos_geometry::{BezPath, PathEl, Point};
///
/// let mut path = BezPath::new();
/// path.move_to((0.0, 0.0));
/// path.quad_to((1.0, 2.0), (2.0, 0.0));
/// path.close_path();
/// assert_eq!(
///     path.elements(),
///     [
///         PathEl::MoveTo(Point::new(0.0, 0.0)),
///         PathEl::QuadTo(Point::new(1.0, 2.0), Point::new(2.0, 0.0)),
///         PathEl::ClosePath,
///     ]
/// );
/// ```
///
/// A path is a list of elements, collected from and extended by them
/// (kurbo's example, its rectangles written by their corners):
///
/// ```
/// use atomos_geometry::{BezPath, Rect, Shape};
///
/// let tolerance = 0.1;
/// let rect = Rect::new(0.0, 0.0, 10.0, 10.0);
/// // These are the same.
/// let path1 = rect.to_path(tolerance);
/// let path2: BezPath = rect.path_elements(tolerance).collect();
/// assert_eq!(path1, path2);
///
/// // A path extended by another.
/// let mut path = rect.to_path(tolerance);
/// let shifted = Rect::new(5.0, 10.0, 15.0, 20.0);
/// path.extend(&shifted.to_path(tolerance));
/// assert_eq!(path.elements().len(), 10);
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BezPath(Vec<PathEl>);

/// An element of a [`BezPath`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PathEl {
    /// A move to the point, which begins a subpath and draws nothing.
    MoveTo(Point),
    /// A line from the current point to the point.
    LineTo(Point),
    /// A quadratic Bezier segment from the current point: its control
    /// point, then its end.
    QuadTo(Point, Point),
    /// A cubic Bezier segment from the current point: its two control
    /// points, then its end.
    CurveTo(Point, Point, Point),
    /// A line back to the subpath's first point, which closes it.
    ClosePath,
}

/// A segment of a [`BezPath`], with its start point.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum PathSeg {
    /// A line.
    Line(Line),
    /// A quadratic Bezier segment.
    Quad(QuadBez),
    /// A cubic Bezier segment.
    Cubic(CubicBez),
}

impl BezPath {
    /// The path of no element.
    #[must_use]
    pub fn new() -> BezPath {
        BezPath::default()
    }

    /// `element` added at the end.
    pub(crate) fn push(&mut self, element: PathEl) {
        self.0.push(element);
    }

    /// A move to `p`, beginning a subpath.
    pub fn move_to(&mut self, p: impl Into<Point>) {
        self.push(PathEl::MoveTo(p.into()));
    }

    /// A line to `p`.
    pub fn line_to(&mut self, p: impl Into<Point>) {
        self.push(PathEl::LineTo(p.into()));
    }

    /// A quadratic Bezier segment through the control point `p1` to `p2`.
    pub fn quad_to(&mut self, p1: impl Into<Point>, p2: impl Into<Point>) {
        self.push(PathEl::QuadTo(p1.into(), p2.into()));
    }

    /// A cubic Bezier segment through the control points `p1` and `p2` to
    /// `p3`.
    pub fn curve_to(&mut self, p1: impl Into<Point>, p2: impl Into<Point>, p3: impl Into<Point>) {
        self.push(PathEl::CurveTo(p1.into(), p2.into(), p3.into()));
    }

    /// A close of the subpath.
    pub fn close_path(&mut self) {
        self.push(PathEl::ClosePath);
    }

    /// The elements.
    #[must_use]
    pub fn elements(&self) -> &[PathEl] {
        &self.0
    }

    /// The elements, one by one.
    pub fn iter(&self) -> std::iter::Copied<std::slice::Iter<'_, PathEl>> {
        self.0.iter().copied()
    }

    /// The segments, each a line, a quadratic or a cubic with its start
    /// point; a close that returns to its subpath's first point from
    /// elsewhere is a line.
    pub(crate) fn segments(&self) -> Segments<impl Iterator<Item = PathEl> + '_> {
        Segments {
            elements: self.0.iter().copied(),
            start_last: None,
        }
    }

    /// Every point transformed by `affine`.
    pub fn apply_affine(&mut self, affine: Affine) {
        for element in &mut self.0 {
            *element = affine * *element;
        }
    }

    /// The path with each subpath drawn the other way: its last point
    /// first, each segment reversed, a closed subpath closed again.
    ///
    /// A subpath of a move alone stays a move; a subpath before the first
    /// move begins, reversed as forwards, at the point its first element
    /// draws to.
    #[must_use]
    pub fn reverse_subpaths(&self) -> BezPath {
        let elements = self.elements();
        let mut reversed = BezPath(Vec::with_capacity(elements.len()));
        let mut start_ix = 0;
        let mut start_pt: Option<Point> = None;
        // A move followed by another move or the end: a degenerate subpath
        // that stays in the output.
        let mut pending_move = false;
        for (ix, element) in elements.iter().enumerate() {
            match *element {
                PathEl::MoveTo(pt) => {
                    if let (true, Some(start)) = (pending_move, start_pt) {
                        reversed.push(PathEl::MoveTo(start));
                    }
                    let run = elements.get(start_ix..ix).unwrap_or_default();
                    if !run.is_empty() {
                        reverse_subpath(start_pt, run, &mut reversed);
                    }
                    pending_move = true;
                    start_pt = Some(pt);
                    start_ix = ix + 1;
                }
                PathEl::ClosePath => {
                    let run = elements.get(start_ix..ix).unwrap_or_default();
                    reverse_subpath(start_pt, run, &mut reversed);
                    reversed.push(PathEl::ClosePath);
                    start_ix = ix + 1;
                    pending_move = false;
                }
                _ => pending_move = false,
            }
        }
        let rest = elements.get(start_ix..).unwrap_or_default();
        if !rest.is_empty() {
            reverse_subpath(start_pt, rest, &mut reversed);
        } else if let (true, Some(start)) = (pending_move, start_pt) {
            reversed.push(PathEl::MoveTo(start));
        }
        reversed
    }
}

/// The run `elements` -- drawing elements alone, no move and no close --
/// of a subpath that begins at `start`, reversed onto `reversed`: a move to
/// its last point, then each segment reversed. Without a start, the
/// subpath begins at the point its first element draws to; without that
/// too, nothing.
fn reverse_subpath(start: Option<Point>, elements: &[PathEl], reversed: &mut BezPath) {
    let Some(start) = start.or_else(|| elements.first().and_then(PathEl::end_point)) else {
        return;
    };
    let end = elements.last().and_then(PathEl::end_point).unwrap_or(start);
    reversed.push(PathEl::MoveTo(end));
    for (ix, element) in elements.iter().enumerate().rev() {
        let before = ix
            .checked_sub(1)
            .and_then(|previous| elements.get(previous))
            .and_then(PathEl::end_point)
            .unwrap_or(start);
        // A run draws in each element: a segment each.
        reversed
            .extend(drawn(start, before, *element).map(|segment| segment.reverse().as_path_el()));
    }
}

/// The segment `element` draws from `last`, the current point, in a
/// subpath that began at `start`: none for a move, nor for a close where
/// the current point is the first already.
fn drawn(start: Point, last: Point, element: PathEl) -> Option<PathSeg> {
    match element {
        PathEl::MoveTo(_) => None,
        PathEl::LineTo(p) => Some(PathSeg::Line(Line::new(last, p))),
        PathEl::QuadTo(p1, p2) => Some(PathSeg::Quad(QuadBez::new(last, p1, p2))),
        PathEl::CurveTo(p1, p2, p3) => Some(PathSeg::Cubic(CubicBez::new(last, p1, p2, p3))),
        PathEl::ClosePath => (last != start).then(|| PathSeg::Line(Line::new(last, start))),
    }
}

impl FromIterator<PathEl> for BezPath {
    fn from_iter<T: IntoIterator<Item = PathEl>>(iter: T) -> Self {
        BezPath(iter.into_iter().collect())
    }
}

impl<'a> IntoIterator for &'a BezPath {
    type Item = PathEl;
    type IntoIter = std::iter::Copied<std::slice::Iter<'a, PathEl>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().copied()
    }
}

impl IntoIterator for BezPath {
    type Item = PathEl;
    type IntoIter = std::vec::IntoIter<PathEl>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// The elements added at the end, as they are: another path's first move
/// begins a subpath of its own.
impl Extend<PathEl> for BezPath {
    fn extend<I: IntoIterator<Item = PathEl>>(&mut self, iter: I) {
        self.0.extend(iter);
    }
}

impl Mul<PathEl> for Affine {
    type Output = PathEl;

    fn mul(self, other: PathEl) -> PathEl {
        match other {
            PathEl::MoveTo(p) => PathEl::MoveTo(self * p),
            PathEl::LineTo(p) => PathEl::LineTo(self * p),
            PathEl::QuadTo(p1, p2) => PathEl::QuadTo(self * p1, self * p2),
            PathEl::CurveTo(p1, p2, p3) => PathEl::CurveTo(self * p1, self * p2, self * p3),
            PathEl::ClosePath => PathEl::ClosePath,
        }
    }
}

impl Mul<BezPath> for Affine {
    type Output = BezPath;

    fn mul(self, mut other: BezPath) -> BezPath {
        other.apply_affine(self);
        other
    }
}

/// The segments of a run of elements, as [`BezPath::segments`] reads them.
pub(crate) struct Segments<I: Iterator<Item = PathEl>> {
    /// The elements left.
    elements: I,
    /// The current subpath's first point and the current point, once a
    /// point is known.
    start_last: Option<(Point, Point)>,
}

impl<I: Iterator<Item = PathEl>> Iterator for Segments<I> {
    type Item = PathSeg;

    fn next(&mut self) -> Option<PathSeg> {
        for element in &mut self.elements {
            // An element that draws before any point begins at the point it
            // draws to, as kurbo read it; a close there closes nothing.
            let Some((start, last)) = self
                .start_last
                .or_else(|| element.end_point().map(|p| (p, p)))
            else {
                continue;
            };
            self.start_last = Some(match element {
                PathEl::MoveTo(p) => (p, p),
                PathEl::ClosePath => (start, start),
                _ => (start, element.end_point().unwrap_or(last)),
            });
            if let Some(segment) = drawn(start, last, element) {
                return Some(segment);
            }
        }
        None
    }
}

impl PathEl {
    /// The point the element ends at; none for a close, whose end is its
    /// subpath's first point.
    pub(crate) fn end_point(&self) -> Option<Point> {
        match *self {
            PathEl::MoveTo(p)
            | PathEl::LineTo(p)
            | PathEl::QuadTo(_, p)
            | PathEl::CurveTo(_, _, p) => Some(p),
            PathEl::ClosePath => None,
        }
    }
}

impl PathSeg {
    /// The element that draws the segment from its start point.
    pub(crate) fn as_path_el(&self) -> PathEl {
        match *self {
            PathSeg::Line(line) => PathEl::LineTo(line.p1),
            PathSeg::Quad(q) => PathEl::QuadTo(q.p1, q.p2),
            PathSeg::Cubic(c) => PathEl::CurveTo(c.p1, c.p2, c.p3),
        }
    }

    /// The same segment drawn from its end to its start.
    pub(crate) fn reverse(&self) -> PathSeg {
        match *self {
            PathSeg::Line(Line { p0, p1 }) => PathSeg::Line(Line::new(p1, p0)),
            PathSeg::Quad(q) => PathSeg::Quad(QuadBez::new(q.p2, q.p1, q.p0)),
            PathSeg::Cubic(c) => PathSeg::Cubic(CubicBez::new(c.p3, c.p2, c.p1, c.p0)),
        }
    }

    /// The tangents at the start and at the end, robust where the segment
    /// is not regular: a control point on its end point gives way to the
    /// next, and a segment of no length has the tangent from its start to
    /// its end (nought).
    pub(crate) fn tangents(&self) -> (Vec2, Vec2) {
        const EPSILON: f64 = 1e-12;
        match *self {
            PathSeg::Line(l) => {
                let d = l.p1 - l.p0;
                (d, d)
            }
            PathSeg::Quad(q) => {
                let d01 = q.p1 - q.p0;
                let d0 = if d01.hypot2() > EPSILON {
                    d01
                } else {
                    q.p2 - q.p0
                };
                let d12 = q.p2 - q.p1;
                let d1 = if d12.hypot2() > EPSILON {
                    d12
                } else {
                    q.p2 - q.p0
                };
                (d0, d1)
            }
            PathSeg::Cubic(c) => {
                let d01 = c.p1 - c.p0;
                let d0 = if d01.hypot2() > EPSILON {
                    d01
                } else {
                    let d02 = c.p2 - c.p0;
                    if d02.hypot2() > EPSILON {
                        d02
                    } else {
                        c.p3 - c.p0
                    }
                };
                let d23 = c.p3 - c.p2;
                let d1 = if d23.hypot2() > EPSILON {
                    d23
                } else {
                    let d13 = c.p3 - c.p1;
                    if d13.hypot2() > EPSILON {
                        d13
                    } else {
                        c.p3 - c.p0
                    }
                };
                (d0, d1)
            }
        }
    }
}

impl ParamCurve for PathSeg {
    fn eval(&self, t: f64) -> Point {
        match *self {
            PathSeg::Line(line) => line.eval(t),
            PathSeg::Quad(quad) => quad.eval(t),
            PathSeg::Cubic(cubic) => cubic.eval(t),
        }
    }

    fn subsegment(&self, range: Range<f64>) -> PathSeg {
        match *self {
            PathSeg::Line(line) => PathSeg::Line(line.subsegment(range)),
            PathSeg::Quad(quad) => PathSeg::Quad(quad.subsegment(range)),
            PathSeg::Cubic(cubic) => PathSeg::Cubic(cubic.subsegment(range)),
        }
    }

    fn start(&self) -> Point {
        match *self {
            PathSeg::Line(line) => line.start(),
            PathSeg::Quad(quad) => quad.start(),
            PathSeg::Cubic(cubic) => cubic.start(),
        }
    }

    fn end(&self) -> Point {
        match *self {
            PathSeg::Line(line) => line.end(),
            PathSeg::Quad(quad) => quad.end(),
            PathSeg::Cubic(cubic) => cubic.end(),
        }
    }
}

impl ParamCurveArclen for PathSeg {
    fn arclen(&self, accuracy: f64) -> f64 {
        match *self {
            PathSeg::Line(line) => line.arclen(accuracy),
            PathSeg::Quad(quad) => quad.arclen(accuracy),
            PathSeg::Cubic(cubic) => cubic.arclen(accuracy),
        }
    }

    fn inv_arclen(&self, arclen: f64, accuracy: f64) -> f64 {
        match *self {
            PathSeg::Line(line) => line.inv_arclen(arclen, accuracy),
            PathSeg::Quad(quad) => quad.inv_arclen(arclen, accuracy),
            PathSeg::Cubic(cubic) => cubic.inv_arclen(arclen, accuracy),
        }
    }
}

impl ParamCurveArea for PathSeg {
    fn signed_area(&self) -> f64 {
        match *self {
            PathSeg::Line(line) => line.signed_area(),
            PathSeg::Quad(quad) => quad.signed_area(),
            PathSeg::Cubic(cubic) => cubic.signed_area(),
        }
    }
}

impl ParamCurveExtrema for PathSeg {
    fn extrema(&self) -> Roots<MAX_EXTREMA> {
        match *self {
            PathSeg::Line(line) => line.extrema(),
            PathSeg::Quad(quad) => quad.extrema(),
            PathSeg::Cubic(cubic) => cubic.extrema(),
        }
    }
}

impl Shape for BezPath {
    /// The elements, as they are, whatever the tolerance.
    fn path_elements(&self, _tolerance: f64) -> impl Iterator<Item = PathEl> {
        self.0.iter().copied()
    }

    fn to_path(&self, _tolerance: f64) -> BezPath {
        self.clone()
    }

    /// The signed area: the sum of its segments', positive where it runs
    /// clockwise and y points down; of an open subpath, its segments'
    /// alone, as kurbo counts them.
    fn area(&self) -> f64 {
        self.segments().map(|segment| segment.signed_area()).sum()
    }

    /// The exact bounds, by each segment's extrema; of a path that draws
    /// nothing, the empty rectangle at the origin.
    fn bounding_box(&self) -> Rect {
        self.segments()
            .map(|segment| ParamCurveExtrema::bounding_box(&segment))
            .reduce(|all, bounds| all.union(bounds))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::{BezPath, PathEl, PathSeg};
    use crate::param_curve::{ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveExtrema};
    use crate::{Affine, CubicBez, Line, Point, QuadBez, Rect, Shape, Vec2};

    impl BezPath {
        /// The path of `elements`, as they are.
        pub(crate) fn from_vec(elements: Vec<PathEl>) -> BezPath {
            BezPath(elements)
        }
    }

    /// The elements of `text`, a path in SVG's absolute commands `M`, `L`,
    /// `Q`, `C` and `Z` alone, each point written `x,y`: kurbo's tests are
    /// written so, and atomos reads no SVG here.
    fn elements_of(text: &str) -> Vec<PathEl> {
        let mut elements = Vec::new();
        let mut command = ' ';
        let mut points = Vec::new();
        for token in text.split_whitespace() {
            let coordinates = match token.chars().next() {
                Some(letter) if letter.is_ascii_alphabetic() => {
                    command = letter;
                    if letter == 'Z' {
                        elements.push(PathEl::ClosePath);
                    }
                    &token[1..]
                }
                _ => token,
            };
            if let Some((x, y)) = coordinates.split_once(',') {
                let parse = |number: &str| number.parse::<f64>().unwrap_or(f64::NAN);
                points.push(Point::new(parse(x), parse(y)));
            }
            match (command, points.as_slice()) {
                ('M', [p]) => elements.push(PathEl::MoveTo(*p)),
                ('L', [p]) => elements.push(PathEl::LineTo(*p)),
                ('Q', [p1, p2]) => elements.push(PathEl::QuadTo(*p1, *p2)),
                ('C', [p1, p2, p3]) => elements.push(PathEl::CurveTo(*p1, *p2, *p3)),
                _ => continue,
            }
            points.clear();
        }
        elements
    }

    /// Asserts that `contour`'s subpaths reversed are `expected`.
    fn reverses_to(contour: &[PathEl], expected: &[PathEl]) {
        let reversed = BezPath::from_vec(contour.to_vec()).reverse_subpaths();
        assert_eq!(reversed.elements(), expected);
    }

    mod elements {
        use super::{Affine, BezPath, PathEl, Point};

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn a_path_holds_the_elements_it_is_given() {
            let mut path = BezPath::new();
            assert_eq!(path, BezPath::default());
            path.move_to((0.0, 0.0));
            path.line_to((1.0, 0.0));
            path.quad_to((2.0, 1.0), (3.0, 0.0));
            path.curve_to((4.0, 1.0), (5.0, -1.0), (6.0, 0.0));
            path.close_path();
            let expected = [
                PathEl::MoveTo(Point::new(0.0, 0.0)),
                PathEl::LineTo(Point::new(1.0, 0.0)),
                PathEl::QuadTo(Point::new(2.0, 1.0), Point::new(3.0, 0.0)),
                PathEl::CurveTo(
                    Point::new(4.0, 1.0),
                    Point::new(5.0, -1.0),
                    Point::new(6.0, 0.0),
                ),
                PathEl::ClosePath,
            ];
            assert_eq!(path.elements(), expected);
            assert_eq!((&path).into_iter().collect::<Vec<_>>(), expected);
            assert_eq!(path.iter().collect::<Vec<_>>(), expected);
            assert_eq!(path.clone().into_iter().collect::<BezPath>(), path);
            let mut longer = BezPath::from_vec(vec![PathEl::MoveTo(Point::ORIGIN)]);
            longer.extend(&path);
            assert_eq!(longer.elements().len(), 6);
            assert_eq!(longer.elements()[..2], [PathEl::MoveTo(Point::ORIGIN); 2]);
            let ends: Vec<Option<Point>> = expected.iter().map(PathEl::end_point).collect();
            assert_eq!(
                ends,
                [
                    Some(Point::new(0.0, 0.0)),
                    Some(Point::new(1.0, 0.0)),
                    Some(Point::new(3.0, 0.0)),
                    Some(Point::new(6.0, 0.0)),
                    None,
                ]
            );
        }

        /// Verifies: REQ-GEOMETRY-2, REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
        #[test]
        fn a_transform_moves_every_point_of_every_element() {
            let mut path = BezPath::new();
            path.move_to((1.0, 1.0));
            path.line_to((2.0, 1.0));
            path.quad_to((3.0, 2.0), (4.0, 1.0));
            path.curve_to((5.0, 2.0), (6.0, 0.0), (7.0, 1.0));
            path.close_path();
            let affine = Affine::new([2.0, 0.0, 0.0, -1.0, 10.0, 20.0]);
            let moved = affine * path.clone();
            let mut applied = path;
            applied.apply_affine(affine);
            assert_eq!(moved, applied);
            assert_eq!(
                moved.elements(),
                [
                    PathEl::MoveTo(Point::new(12.0, 19.0)),
                    PathEl::LineTo(Point::new(14.0, 19.0)),
                    PathEl::QuadTo(Point::new(16.0, 18.0), Point::new(18.0, 19.0)),
                    PathEl::CurveTo(
                        Point::new(20.0, 18.0),
                        Point::new(22.0, 20.0),
                        Point::new(24.0, 19.0)
                    ),
                    PathEl::ClosePath,
                ]
            );
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: syntax. Oracle: reference (kurbo 0.13.2's derived forms).
        #[test]
        fn a_path_and_its_elements_print_as_kurbo_s() {
            let mut path = BezPath::new();
            path.move_to((0.0, 0.0));
            path.line_to((1.0, 2.0));
            path.quad_to((3.0, 4.0), (5.0, 6.0));
            path.curve_to((7.0, 8.0), (9.0, 10.0), (11.5, -0.0));
            path.close_path();
            assert_eq!(
                format!("{path:?}"),
                "BezPath([MoveTo((0.0, 0.0)), LineTo((1.0, 2.0)), QuadTo((3.0, 4.0), (5.0, 6.0)), \
                 CurveTo((7.0, 8.0), (9.0, 10.0), (11.5, -0.0)), ClosePath])"
            );
            assert_eq!(
                format!("{:?}", PathEl::LineTo(Point::new(f64::NAN, 1e300))),
                "LineTo((NaN, 1e300))"
            );
            assert_eq!(format!("{:?}", BezPath::new()), "BezPath([])");
        }
    }

    mod segments {
        use super::{BezPath, CubicBez, Line, PathEl, PathSeg, Point, QuadBez, elements_of};

        /// Ported from kurbo's
        /// `test_elements_to_segments_closepath_refers_to_last_moveto`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: scenario. Oracle: specification.
        #[test]
        fn a_close_returns_to_the_last_move() {
            let path = BezPath::from_vec(elements_of("M5,5 L15,15 M10,10 L15,15 Z"));
            let segments: Vec<PathSeg> = path.segments().collect();
            assert_eq!(
                segments,
                [
                    PathSeg::Line(Line::new((5.0, 5.0), (15.0, 15.0))),
                    PathSeg::Line(Line::new((10.0, 10.0), (15.0, 15.0))),
                    PathSeg::Line(Line::new((15.0, 15.0), (10.0, 10.0))),
                ]
            );
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn each_drawing_element_is_a_segment_from_the_current_point() {
            let path = BezPath::from_vec(elements_of("M0,0 Q1,1 2,0 C3,1 4,1 5,0 L5,5 Z M9,9 Z"));
            let segments: Vec<PathSeg> = path.segments().collect();
            assert_eq!(
                segments,
                [
                    PathSeg::Quad(QuadBez::new((0.0, 0.0), (1.0, 1.0), (2.0, 0.0))),
                    PathSeg::Cubic(CubicBez::new(
                        (2.0, 0.0),
                        (3.0, 1.0),
                        (4.0, 1.0),
                        (5.0, 0.0)
                    )),
                    PathSeg::Line(Line::new((5.0, 0.0), (5.0, 5.0))),
                    PathSeg::Line(Line::new((5.0, 5.0), (0.0, 0.0))),
                ]
            );
            // A close on its first point draws nothing; after it, drawing
            // goes on from that point.
            let path = BezPath::from_vec(elements_of("M0,0 L1,0 L0,0 Z L2,2"));
            let ends: Vec<Point> = path
                .segments()
                .map(|segment| segment.as_path_el().end_point().unwrap_or(Point::ORIGIN))
                .collect();
            assert_eq!(
                ends,
                [
                    Point::new(1.0, 0.0),
                    Point::new(0.0, 0.0),
                    Point::new(2.0, 2.0)
                ]
            );
        }

        /// kurbo's `test_elements_to_segments_starts_on_closepath` and
        /// `test_must_not_start_on_quad` panicked; atomos reads such paths.
        ///
        /// Verifies: REQ-GEOMETRY-2, REQ-GEOMETRY-8. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_path_not_begun_by_a_move_is_read_without_a_panic() {
            let closed = BezPath::from_vec(vec![PathEl::ClosePath, PathEl::ClosePath]);
            assert_eq!(closed.segments().count(), 0);
            let path = BezPath::from_vec(elements_of("Q5,5 10,10 L15,15 Z"));
            let segments: Vec<PathSeg> = path.segments().collect();
            assert_eq!(
                segments,
                [
                    PathSeg::Quad(QuadBez::new((10.0, 10.0), (5.0, 5.0), (10.0, 10.0))),
                    PathSeg::Line(Line::new((10.0, 10.0), (15.0, 15.0))),
                    PathSeg::Line(Line::new((15.0, 15.0), (10.0, 10.0))),
                ]
            );
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn a_segment_reversed_runs_from_its_end() {
            let line = PathSeg::Line(Line::new((0.0, 0.0), (1.0, 2.0)));
            let quad = PathSeg::Quad(QuadBez::new((0.0, 0.0), (1.0, 2.0), (3.0, 0.0)));
            let cubic = PathSeg::Cubic(CubicBez::new(
                (0.0, 0.0),
                (1.0, 2.0),
                (3.0, 2.0),
                (4.0, 0.0),
            ));
            assert_eq!(
                line.reverse(),
                PathSeg::Line(Line::new((1.0, 2.0), (0.0, 0.0)))
            );
            assert_eq!(
                quad.reverse(),
                PathSeg::Quad(QuadBez::new((3.0, 0.0), (1.0, 2.0), (0.0, 0.0)))
            );
            assert_eq!(
                cubic.reverse(),
                PathSeg::Cubic(CubicBez::new(
                    (4.0, 0.0),
                    (3.0, 2.0),
                    (1.0, 2.0),
                    (0.0, 0.0)
                ))
            );
            assert_eq!(line.as_path_el(), PathEl::LineTo(Point::new(1.0, 2.0)));
            assert_eq!(
                quad.as_path_el(),
                PathEl::QuadTo(Point::new(1.0, 2.0), Point::new(3.0, 0.0))
            );
            assert_eq!(
                cubic.as_path_el(),
                PathEl::CurveTo(
                    Point::new(1.0, 2.0),
                    Point::new(3.0, 2.0),
                    Point::new(4.0, 0.0)
                )
            );
        }
    }

    mod curves {
        use super::{
            CubicBez, Line, ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveExtrema,
            PathSeg, Point, QuadBez, Rect, Vec2,
        };

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: relation (each variant is its curve).
        #[test]
        fn a_segment_measures_as_its_curve() {
            let line = Line::new((0.0, 0.0), (3.0, 4.0));
            let quad = QuadBez::new((0.0, 0.0), (1.0, 2.0), (3.0, 0.0));
            let cubic = CubicBez::new((0.0, 0.0), (1.0, 2.0), (3.0, -2.0), (4.0, 0.0));
            let segments = [
                PathSeg::Line(line),
                PathSeg::Quad(quad),
                PathSeg::Cubic(cubic),
            ];
            let [l, q, c] = segments;
            assert_eq!(l.eval(0.25), line.eval(0.25));
            assert_eq!(q.eval(0.25), quad.eval(0.25));
            assert_eq!(c.eval(0.25), cubic.eval(0.25));
            assert_eq!(
                l.subsegment(0.5..1.0),
                PathSeg::Line(line.subsegment(0.5..1.0))
            );
            assert_eq!(
                q.subsegment(0.5..1.0),
                PathSeg::Quad(quad.subsegment(0.5..1.0))
            );
            assert_eq!(
                c.subsegment(0.5..1.0),
                PathSeg::Cubic(cubic.subsegment(0.5..1.0))
            );
            assert_eq!([l.start(), q.start(), c.start()], [Point::ORIGIN; 3]);
            assert_eq!(
                [l.end(), q.end(), c.end()],
                [line.end(), quad.end(), cubic.end()]
            );
            assert_eq!(
                [l.arclen(1e-9), q.arclen(1e-9), c.arclen(1e-9)],
                [line.arclen(1e-9), quad.arclen(1e-9), cubic.arclen(1e-9)]
            );
            assert_eq!(
                [
                    l.inv_arclen(1.0, 1e-9),
                    q.inv_arclen(1.0, 1e-9),
                    c.inv_arclen(1.0, 1e-9)
                ],
                [
                    line.inv_arclen(1.0, 1e-9),
                    quad.inv_arclen(1.0, 1e-9),
                    cubic.inv_arclen(1.0, 1e-9)
                ]
            );
            assert_eq!(
                [l.signed_area(), q.signed_area(), c.signed_area()],
                [line.signed_area(), quad.signed_area(), cubic.signed_area()]
            );
            assert_eq!(l.extrema().len(), 0);
            assert_eq!(&*q.extrema(), &*quad.extrema());
            assert_eq!(&*c.extrema(), &*cubic.extrema());
            assert_eq!(
                ParamCurveExtrema::bounding_box(&l),
                Rect::new(0.0, 0.0, 3.0, 4.0)
            );
        }

        /// Ported in spirit from kurbo's segment tangents, each fallback
        /// taken once.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_tangent_passes_over_a_control_point_on_its_end() {
            let tangents = |segment: PathSeg| segment.tangents();
            assert_eq!(
                tangents(PathSeg::Line(Line::new((1.0, 1.0), (4.0, 5.0)))),
                (Vec2::new(3.0, 4.0), Vec2::new(3.0, 4.0))
            );
            let quad =
                |p1: (f64, f64)| tangents(PathSeg::Quad(QuadBez::new((0.0, 0.0), p1, (4.0, 0.0))));
            assert_eq!(
                quad((1.0, 2.0)),
                (Vec2::new(1.0, 2.0), Vec2::new(3.0, -2.0))
            );
            assert_eq!(quad((0.0, 0.0)), (Vec2::new(4.0, 0.0), Vec2::new(4.0, 0.0)));
            assert_eq!(quad((4.0, 0.0)), (Vec2::new(4.0, 0.0), Vec2::new(4.0, 0.0)));
            let cubic = |p1: (f64, f64), p2: (f64, f64)| {
                tangents(PathSeg::Cubic(CubicBez::new(
                    (0.0, 0.0),
                    p1,
                    p2,
                    (6.0, 0.0),
                )))
            };
            assert_eq!(
                cubic((1.0, 1.0), (5.0, 1.0)),
                (Vec2::new(1.0, 1.0), Vec2::new(1.0, -1.0))
            );
            // The first handle on the start: the second gives the way.
            assert_eq!(cubic((0.0, 0.0), (5.0, 1.0)).0, Vec2::new(5.0, 1.0));
            // Both on the start: the chord.
            assert_eq!(
                cubic((0.0, 0.0), (0.0, 0.0)),
                (Vec2::new(6.0, 0.0), Vec2::new(6.0, 0.0))
            );
            // The second handle on the end: the first gives the way.
            assert_eq!(cubic((1.0, 1.0), (6.0, 0.0)).1, Vec2::new(5.0, -1.0));
            // Both on the end: the chord.
            assert_eq!(
                cubic((6.0, 0.0), (6.0, 0.0)),
                (Vec2::new(6.0, 0.0), Vec2::new(6.0, 0.0))
            );
        }
    }

    mod reversal {
        use super::{BezPath, PathEl, elements_of, reverses_to};

        /// Ported from kurbo's `test_reverse_unclosed`,
        /// `test_reverse_closed_triangle`, `test_reverse_closed_shape`,
        /// `test_reverse_multiple_subpaths` and `test_reverse_lines`, their
        /// SVG read by the test's own reader.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: scenario. Oracle: reference (kurbo 0.13.2's expected paths).
        #[test]
        fn subpaths_reverse_as_kurbo_s_do() {
            let unclosed = "M10,10 Q40,40 60,10 L100,10 C125,10 150,50 125,60";
            let unclosed_reversed = "M125,60 C150,50 125,10 100,10 L60,10 Q40,40 10,10";
            let triangle = "M100,100 L150,200 L50,200 Z";
            let triangle_reversed = "M50,200 L150,200 L100,100 Z";
            let shape = "M125,100 Q200,150 175,300 C150,150 50,150 25,300 Q0,150 75,100 L100,50 Z";
            let shape_reversed =
                "M100,50 L75,100 Q0,150 25,300 C50,150 150,150 175,300 Q200,150 125,100 Z";
            for (path, expected) in [
                (unclosed.to_owned(), unclosed_reversed.to_owned()),
                (triangle.to_owned(), triangle_reversed.to_owned()),
                (shape.to_owned(), shape_reversed.to_owned()),
                (
                    format!("{unclosed} {triangle} {shape}"),
                    format!("{unclosed_reversed} {triangle_reversed} {shape_reversed}"),
                ),
                (
                    "M0,0 L1,1 L2,2 L3,3 Z".to_owned(),
                    "M3,3 L2,2 L1,1 L0,0 Z".to_owned(),
                ),
            ] {
                reverses_to(&elements_of(&path), &elements_of(&expected));
            }
        }

        /// Ported from kurbo's reversal tests after fonttools'
        /// `reverseContourPen_test.py`, and its `test_reverse_multiple_moves`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: decision-table. Oracle: reference (fonttools' expected contours, as kurbo 0.13.2 ports them).
        #[test]
        fn contours_reverse_as_fonttools_s_do() {
            for (contour, expected) in [
                // Multiple moves, and a degenerate subpath.
                ("M2,2 M3,3 Z M4,4", "M2,2 M3,3 Z M4,4"),
                // Closed, the last line not on the move: the closing line
                // is written.
                ("M0,0 L1,1 L2,2 L3,3 Z", "M3,3 L2,2 L1,1 L0,0 Z"),
                ("M0,0 L1,1 L2,2 L0,0 Z", "M0,0 L2,2 L1,1 L0,0 Z"),
                ("M0,0 L0,0 L1,1 L2,2 Z", "M2,2 L1,1 L0,0 L0,0 Z"),
                ("M0,0 L1,1 Z", "M1,1 L0,0 Z"),
                (
                    "M0,0 C1,1 2,2 3,3 C4,4 5,5 0,0 Z",
                    "M0,0 C5,5 4,4 3,3 C2,2 1,1 0,0 Z",
                ),
                (
                    "M0,0 C1,1 2,2 3,3 C4,4 5,5 6,6 Z",
                    "M6,6 C5,5 4,4 3,3 C2,2 1,1 0,0 Z",
                ),
                (
                    "M0,0 L1,1 C2,2 3,3 4,4 C5,5 6,6 7,7 Z",
                    "M7,7 C6,6 5,5 4,4 C3,3 2,2 1,1 L0,0 Z",
                ),
                ("M0,0 Q1,1 2,2 Q3,3 0,0 Z", "M0,0 Q3,3 2,2 Q1,1 0,0 Z"),
                ("M0,0 Q1,1 2,2 Q3,3 4,4 Z", "M4,4 Q3,3 2,2 Q1,1 0,0 Z"),
                ("M0,0 L1,1 Q2,2 3,3 Z", "M3,3 Q2,2 1,1 L0,0 Z"),
                ("", ""),
                ("M0,0", "M0,0"),
                ("M0,0 Z", "M0,0 Z"),
                ("M0,0 L1,1", "M1,1 L0,0"),
                ("M0,0 C1,1 2,2 3,3", "M3,3 C2,2 1,1 0,0"),
                ("M0,0 C1,1 2,2 3,3 L4,4", "M4,4 L3,3 C2,2 1,1 0,0"),
                ("M0,0 L1,1 C2,2 3,3 4,4", "M4,4 C3,3 2,2 1,1 L0,0"),
                (
                    "M848,348 L848,348 Q848,526 449,704 Q848,171 848,348 Z",
                    "M848,348 Q848,171 449,704 Q848,526 848,348 L848,348 Z",
                ),
                (
                    "M0,651 L0,101 L0,101 L0,651 L0,651 Z",
                    "M0,651 L0,651 L0,101 L0,101 L0,651 Z",
                ),
            ] {
                reverses_to(&elements_of(contour), &elements_of(expected));
            }
        }

        /// Verifies: REQ-GEOMETRY-2, REQ-GEOMETRY-8. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_path_not_begun_by_a_move_reverses_without_a_panic() {
            // Drawing before the first move begins at its first point.
            reverses_to(
                &elements_of("L1,1 L2,2 M5,5 L6,6"),
                &elements_of("M2,2 L1,1 L1,1 M6,6 L5,5"),
            );
            reverses_to(&elements_of("Q1,1 2,2 Z"), &elements_of("M2,2 Q1,1 2,2 Z"));
            // A close before any point closes nothing.
            reverses_to(&[PathEl::ClosePath], &[PathEl::ClosePath]);
            let twice = BezPath::from_vec(elements_of("M0,0 L1,0 L1,1 Z"))
                .reverse_subpaths()
                .reverse_subpaths();
            assert_eq!(twice.elements(), elements_of("M0,0 L1,0 L1,1 Z"));
        }
    }

    mod shape {
        use std::cmp::Ordering;

        use super::{BezPath, PathEl, Rect, Shape, elements_of};

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn a_path_s_area_is_signed_by_its_direction() {
            let square = BezPath::from_vec(elements_of("M0,0 L2,0 L2,2 L0,2 Z"));
            assert_eq!(square.area(), 4.0);
            assert_eq!(square.reverse_subpaths().area(), -4.0);
            assert_eq!(BezPath::new().area(), 0.0);
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn a_path_s_bounds_hold_its_curves_exactly() {
            // The quadratic's extreme is at its middle, y = 1; the control
            // point at 2 lies outside.
            let path = BezPath::from_vec(elements_of("M0,0 Q1,2 2,0 L3,-1"));
            assert_eq!(path.bounding_box(), Rect::new(0.0, -1.0, 3.0, 1.0));
            assert_eq!(BezPath::new().bounding_box(), Rect::default());
            assert_eq!(
                BezPath::from_vec(elements_of("M5,5")).bounding_box(),
                Rect::default()
            );
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn a_path_is_its_own_shape_at_any_tolerance() {
            let path = BezPath::from_vec(elements_of("M0,0 C1,1 2,1 3,0 Z"));
            for tolerance in [0.0, f64::NAN, 1.0] {
                assert_eq!(path.to_path(tolerance), path);
                assert_eq!(
                    path.path_elements(tolerance).collect::<Vec<PathEl>>(),
                    path.elements()
                );
            }
        }

        /// Verifies: REQ-GEOMETRY-8. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_path_of_nan_points_measures_without_a_panic() {
            let mut path = BezPath::new();
            path.move_to((0.0, 0.0));
            path.quad_to((1.0, f64::NAN), (2.0, 0.0));
            path.curve_to((3.0, 1.0), (f64::NAN, 1.0), (5.0, 0.0));
            path.line_to((1.0, 1.0));
            path.close_path();
            assert!(path.area().is_nan());
            assert_eq!(path.segments().count(), 4);
            // Bounds are never inverted, NaN or not.
            let bounds = path.bounding_box();
            let inverted = |low: f64, high: f64| low.partial_cmp(&high) == Some(Ordering::Greater);
            assert!(
                !inverted(bounds.x0, bounds.x1) && !inverted(bounds.y0, bounds.y1),
                "{bounds:?}"
            );
            assert_eq!(
                path.reverse_subpaths().elements().len(),
                path.elements().len()
            );
        }
    }
}
