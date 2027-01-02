// SPDX-License-Identifier: Apache-2.0

//! Follows `kurbo`: `src/stroke.rs`; the stroker, its joins and caps; its
//! bound, its refusals and its stop by the caller's budget, and the sides
//! of a subpath kept as segments that each have an end, are atomos's own.
//!
//! A path's stroke: the outline a path stroked with a width, a join, a cap
//! at each end and a miter limit covers, as a path to fill within the
//! caller's tolerance; and the dash that cuts a path into the pieces a
//! dashed stroke covers.
//!
//! The stroke is made of parallel curves of each segment ([`offset`]),
//! joined and capped, rather than as the rigorous sweep of the pen, which
//! needs evolutes in general (Nehab 2020, "Converting stroked primitives to
//! filled primitives", discusses both). A subpath of no length is stroked
//! by its caps, as SVG 1.1 strokes it: butt caps make nothing, round and
//! square caps a dot, pointed along the x axis where the path gives no
//! direction.
//!
//! A path a document or a file chose may be hostile: a dash of a millionth
//! over a path of a million, a path of ten million elements. So a stroke
//! and a dash take a [`Bound`] on the path elements they make and the
//! caller's [`Budget`], whose request they check before each element they
//! read or make; past the bound, or once the request is stale, they stop
//! with a [`Refusal`] that says which, and what they made is dropped. What
//! has no meaning is refused before any work: a width, point, miter limit,
//! dash entry, dash phase or tolerance that is not finite, a negative
//! width, miter limit or dash entry, a tolerance not above nought, and a
//! dash array whose entries are all nought (ISO 32000-2, 8.4.3.6).

mod dash;
mod offset;

use std::f64::consts::PI;
use std::fmt;

use atomos_budget::{Budget, Stop};

use self::dash::Dashing;
use crate::roots::solve_quadratic;
use crate::{Affine, Arc, BezPath, CubicBez, PathEl, PathSeg, Point, QuadBez, Vec2};

pub use self::dash::dash;

/// The tolerance of round joins and caps, on the unit circle that is then
/// scaled to the half width: kurbo's, which does not scale it with the
/// caller's tolerance (its "TODO: scale").
const ROUND_TOLERANCE: f64 = 1e-3;

/// How two segments of a stroke meet (ISO 32000-2, 8.4.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Join {
    /// The two segments end square, and the notch between their outer
    /// corners is filled with a triangle.
    Bevel,
    /// The outer edges of the two segments run on until they meet, unless
    /// the miter limit refuses the length; a bevel join then.
    Miter,
    /// An arc of the half width about the point the segments meet.
    Round,
}

/// The shape of a stroke at an end of an open subpath and of each dash
/// (ISO 32000-2, 8.4.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cap {
    /// Square at the end, reaching no further.
    Butt,
    /// On past the end by half the width, square there.
    Square,
    /// A half circle of the half width about the end.
    Round,
}

/// The pen a path is stroked with.
#[derive(Debug, Clone, PartialEq)]
pub struct Stroke {
    /// The width, in the path's units: the outline keeps half of it from
    /// the path on either side.
    pub width: f64,
    /// How segments meet.
    pub join: Join,
    /// The miter limit: the longest a miter join may be, as a ratio of its
    /// length to the width, before it is a bevel -- ISO 32000-2's ratio
    /// (8.4.3.5), `1 / sin(phi / 2)` for segments meeting at `phi`.
    pub miter_limit: f64,
    /// The shape at the start of an open subpath and of each dash.
    pub start_cap: Cap,
    /// The shape at the end of an open subpath and of each dash.
    pub end_cap: Cap,
    /// The dash array: lengths along the path in its own units, dash and
    /// gap in turn, the array used twice over where it has an odd count;
    /// empty for a solid line.
    pub dash_pattern: Vec<f64>,
    /// The dash phase: how far into the dash array each subpath starts.
    pub dash_offset: f64,
}

impl Stroke {
    /// A solid stroke of `width`, with round joins and caps and a miter
    /// limit of 4 for the day the join is made a miter.
    #[must_use]
    pub const fn new(width: f64) -> Self {
        Self {
            width,
            join: Join::Round,
            miter_limit: 4.0,
            start_cap: Cap::Round,
            end_cap: Cap::Round,
            dash_pattern: Vec::new(),
            dash_offset: 0.0,
        }
    }

    /// The stroke with segments meeting by `join`.
    #[must_use]
    pub const fn with_join(mut self, join: Join) -> Self {
        self.join = join;
        self
    }

    /// The stroke with the miter limit `limit`.
    #[must_use]
    pub const fn with_miter_limit(mut self, limit: f64) -> Self {
        self.miter_limit = limit;
        self
    }

    /// The stroke with `cap` at the start of each open subpath and dash.
    #[must_use]
    pub const fn with_start_cap(mut self, cap: Cap) -> Self {
        self.start_cap = cap;
        self
    }

    /// The stroke with `cap` at the end of each open subpath and dash.
    #[must_use]
    pub const fn with_end_cap(mut self, cap: Cap) -> Self {
        self.end_cap = cap;
        self
    }

    /// The stroke with `cap` at both ends.
    #[must_use]
    pub const fn with_caps(mut self, cap: Cap) -> Self {
        self.start_cap = cap;
        self.end_cap = cap;
        self
    }

    /// The stroke dashed by the array `pattern` from the phase `offset`.
    #[must_use]
    pub fn with_dashes(mut self, offset: f64, pattern: impl IntoIterator<Item = f64>) -> Self {
        self.dash_offset = offset;
        self.dash_pattern.clear();
        self.dash_pattern.extend(pattern);
        self
    }
}

/// The most path elements a stroke's outline or a dash may hold: what the
/// caller lets one path make, at most [`Bound::CEILING`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bound {
    /// The path elements.
    elements: usize,
}

impl Bound {
    /// The highest bound a caller may set: 2^22 path elements, 56 bytes
    /// each, about 235 MB of outline, which a stroke may hold twice over
    /// while it builds and a dashed stroke three times.
    pub const CEILING: usize = 1 << 22;

    /// A bound of `elements` path elements; none above [`Bound::CEILING`].
    #[must_use]
    pub const fn new(elements: usize) -> Option<Self> {
        if elements > Self::CEILING {
            None
        } else {
            Some(Self { elements })
        }
    }

    /// The path elements it lets one path make.
    #[must_use]
    pub const fn elements(self) -> usize {
        self.elements
    }
}

/// What a refusal names that has no meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantity {
    /// The stroke's width.
    Width,
    /// The stroke's miter limit.
    MiterLimit,
    /// An entry of the dash array.
    DashEntry,
    /// The dash array's period: the sum of its entries, twice that for an
    /// odd count.
    DashPeriod,
    /// The dash phase.
    DashPhase,
    /// The tolerance.
    Tolerance,
    /// A point of the path.
    Point,
    /// The length of a segment of the path, which a dash measures: finite
    /// points too far apart for `f64`.
    Length,
    /// A point of the outline: finite points and a finite width whose
    /// outline leaves the range of `f64`.
    Outline,
}

impl fmt::Display for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Width => "the stroke's width",
            Self::MiterLimit => "the miter limit",
            Self::DashEntry => "an entry of the dash array",
            Self::DashPeriod => "the dash array's period",
            Self::DashPhase => "the dash phase",
            Self::Tolerance => "the tolerance",
            Self::Point => "a point of the path",
            Self::Length => "the length of a segment of the path",
            Self::Outline => "a point of the outline",
        })
    }
}

atomos_error::error! {
    /// Why a stroke or a dash made no path.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// The outline would hold more path elements than its bound.
        #[error("the stroke would exceed its bound of {0} path elements")]
        StrokeBound(usize),
        /// The dash would make more path elements than its bound.
        #[error("the dash would exceed its bound of {0} path elements")]
        DashBound(usize),
        /// The caller's budget stopped the work: its request is stale.
        #[error(transparent)]
        Stopped(#[from] Stop),
        /// A quantity is not finite.
        #[error("{0} is not finite")]
        NotFinite(Quantity),
        /// A width, miter limit or dash entry is below nought.
        #[error("{0} is negative")]
        Negative(Quantity),
        /// The tolerance is nought or below.
        #[error("the tolerance is not above nought")]
        ToleranceNotPositive,
        /// The dash array's entries are all nought, which ISO 32000-2
        /// (8.4.3.6) makes no pattern.
        #[error("the dash array's entries are all nought")]
        DashOfNoLength,
    }
}

/// Strokes `path` with `style` within `tolerance`: the outline, a path to
/// fill by the non-zero rule, of at most `bound`'s path elements.
///
/// The stroke checks `budget`'s request before each element of the path
/// it reads and, dashed, each element the dash makes. A dash is held to
/// `bound` too: a dash of pieces that stroke to nothing -- dashes of no
/// length with butt caps -- still ends there.
///
/// The output's segments grow at least as the tolerance's -1/4 power: a
/// tolerance 1/16 as large about doubles them. Round joins and caps are
/// drawn to a tolerance of a thousandth of the half width, whatever the
/// caller's (as kurbo draws them).
///
/// # Errors
///
/// [`Refusal::StrokeBound`] where the outline would exceed `bound`,
/// [`Refusal::DashBound`] where the dash would, and [`Refusal::Stopped`]
/// once the request is stale; before any work, a [`Refusal::NotFinite`]
/// width, miter limit, dash entry, dash period, dash phase or tolerance, a
/// [`Refusal::Negative`] width, miter limit or dash entry,
/// [`Refusal::ToleranceNotPositive`] and [`Refusal::DashOfNoLength`]; and
/// as it reads, a point of the path, or dashed the length of a segment,
/// that is [`Refusal::NotFinite`], and at the end an outline whose
/// arithmetic left the range of `f64`.
///
/// # Examples
///
/// A line 10 long stroked 2 wide with butt caps is the rectangle about it:
///
/// ```
/// use atomos_budget::{Budget, Limits};
/// use atomos_geometry::{BezPath, Bound, Cap, Shape as _, Stroke, stroke};
///
/// let mut line = BezPath::new();
/// line.move_to((0.0, 0.0));
/// line.line_to((10.0, 0.0));
/// let style = Stroke::new(2.0).with_caps(Cap::Butt);
/// let bound = Bound::new(64).expect("within the ceiling");
/// let budget = Budget::new(Limits::UNLIMITED);
/// let outline = stroke(line, &style, 0.01, bound, &budget)?;
/// assert_eq!(outline.area().abs(), 20.0);
/// # Ok::<(), atomos_geometry::Refusal>(())
/// ```
pub fn stroke(
    path: impl IntoIterator<Item = PathEl>,
    style: &Stroke,
    tolerance: f64,
    bound: Bound,
    budget: &Budget,
) -> Result<BezPath, Refusal> {
    stroked(&mut path.into_iter(), style, tolerance, bound, budget)
}

/// The work of [`stroke`], its path taken as a trait object: one copy of
/// the code for every kind of path.
fn stroked(
    path: &mut dyn Iterator<Item = PathEl>,
    style: &Stroke,
    tolerance: f64,
    bound: Bound,
    budget: &Budget,
) -> Result<BezPath, Refusal> {
    meaningful(style, tolerance)?;
    let mut stroker = Stroker::new(style, tolerance, bound);
    if style.dash_pattern.is_empty() {
        stroker.run(|| Ok(read(path, budget)?.map(Element::Path)))?;
    } else {
        let mut dashing = Dashing::new(path, style.dash_offset, &style.dash_pattern, bound, budget);
        stroker.run(|| dashing.next_element())?;
    }
    finite(stroker.output)
}

/// `outline`, once each of its points is found finite.
fn finite(outline: BezPath) -> Result<BezPath, Refusal> {
    if outline.elements().iter().all(element_finite) {
        Ok(outline)
    } else {
        Err(Refusal::NotFinite(Quantity::Outline))
    }
}

/// Whether each point of `element` is finite.
fn element_finite(element: &PathEl) -> bool {
    let finite = |p: &Point| p.x.is_finite() && p.y.is_finite();
    match element {
        PathEl::MoveTo(p) | PathEl::LineTo(p) => finite(p),
        PathEl::QuadTo(p1, p2) => finite(p1) && finite(p2),
        PathEl::CurveTo(p1, p2, p3) => finite(p1) && finite(p2) && finite(p3),
        PathEl::ClosePath => true,
    }
}

/// Refuses a style or tolerance that has no meaning.
fn meaningful(style: &Stroke, tolerance: f64) -> Result<(), Refusal> {
    if !tolerance.is_finite() {
        return Err(Refusal::NotFinite(Quantity::Tolerance));
    }
    if tolerance <= 0.0 {
        return Err(Refusal::ToleranceNotPositive);
    }
    for (value, quantity) in [
        (style.width, Quantity::Width),
        (style.miter_limit, Quantity::MiterLimit),
    ] {
        if !value.is_finite() {
            return Err(Refusal::NotFinite(quantity));
        }
        if value < 0.0 {
            return Err(Refusal::Negative(quantity));
        }
    }
    dash::meaningful(style.dash_offset, &style.dash_pattern)
}

/// The next element of `path`, once `budget`'s request is found current;
/// none at its end.
fn read(
    path: &mut dyn Iterator<Item = PathEl>,
    budget: &Budget,
) -> Result<Option<PathEl>, Refusal> {
    budget.check()?;
    match path.next() {
        Some(element) if !element_finite(&element) => Err(Refusal::NotFinite(Quantity::Point)),
        element => Ok(element),
    }
}

/// An element the stroker strokes: one of the path, or a dash of no
/// length, which keeps the direction of the path beneath it for its caps.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Element {
    /// An element of the path, or of a dash.
    Path(PathEl),
    /// A dash of no length at `point`, pointing along `tangent`; along none
    /// where it is nought.
    Degenerate {
        /// Where it is.
        point: Point,
        /// The direction of the path there.
        tangent: Vec2,
    },
}

impl Element {
    /// The path element it is: a dash of no length is a line to where it
    /// is, after the move there.
    fn into_path_element(self) -> PathEl {
        match self {
            Self::Path(element) => element,
            Self::Degenerate { point, .. } => PathEl::LineTo(point),
        }
    }
}

/// A segment of one side of a subpath's stroke as it is built.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Segment {
    /// A line to its point.
    Line(Point),
    /// A cubic Bezier through two control points to its end.
    Curve(Point, Point, Point),
}

impl Segment {
    /// Where it ends.
    fn end(self) -> Point {
        match self {
            Self::Line(end) | Self::Curve(_, _, end) => end,
        }
    }
}

/// One side of a subpath's stroke as it is built: where it starts, and its
/// segments, each of which ends somewhere.
#[derive(Debug, Default)]
struct Side {
    /// Where it starts.
    start: Point,
    /// Its segments, in order.
    segments: Vec<Segment>,
}

impl Side {
    /// Starts the side anew at `start`.
    fn begin(&mut self, start: Point) {
        self.start = start;
        self.segments.clear();
    }

    /// Adds a line to `end`.
    fn line_to(&mut self, end: Point) {
        self.segments.push(Segment::Line(end));
    }

    /// Adds a cubic Bezier through `p1` and `p2` to `p3`.
    fn curve_to(&mut self, p1: Point, p2: Point, p3: Point) {
        self.segments.push(Segment::Curve(p1, p2, p3));
    }

    /// Where it ends now.
    fn end(&self) -> Point {
        self.segments
            .last()
            .map_or(self.start, |segment| segment.end())
    }

    /// The path elements it would write: its move and its segments.
    fn elements(&self) -> usize {
        1 + self.segments.len()
    }

    /// Writes it to `out` as a move to its start and its segments.
    fn write(&self, out: &mut BezPath) {
        out.move_to(self.start);
        for segment in &self.segments {
            match *segment {
                Segment::Line(end) => out.line_to(end),
                Segment::Curve(p1, p2, p3) => out.curve_to(p1, p2, p3),
            }
        }
    }

    /// Writes its segments to `out` backward, from its end to its start,
    /// without a move.
    fn write_reversed(&self, out: &mut BezPath) {
        let mut ends = self
            .segments
            .iter()
            .rev()
            .skip(1)
            .map(|segment| segment.end());
        for segment in self.segments.iter().rev() {
            let end = ends.next().unwrap_or(self.start);
            match *segment {
                Segment::Line(_) => out.line_to(end),
                Segment::Curve(p1, p2, _) => out.curve_to(p2, p1, end),
            }
        }
    }
}

/// The stroke of one path as it is built.
#[derive(Debug)]
struct Stroker<'a> {
    /// The pen.
    style: &'a Stroke,
    /// The caller's tolerance.
    tolerance: f64,
    /// The most path elements the outline may hold.
    bound: Bound,
    /// The subpaths stroked so far.
    output: BezPath,
    /// The side at minus half the width from the path, to the path's right
    /// where y points down.
    forward: Side,
    /// The side at plus half the width.
    backward: Side,
    /// Whether the subpath has a stroked segment, so that both sides are
    /// begun.
    begun: bool,
    /// Where the subpath starts.
    start_point: Point,
    /// The normal at its start, of half the width's length.
    start_normal: Vec2,
    /// The tangent at its start.
    start_tangent: Vec2,
    /// Where the stroke has got to.
    last_point: Point,
    /// The tangent there.
    last_tangent: Vec2,
    /// Whether the subpath has elements but no segment of any length yet,
    /// so that its end strokes caps alone.
    degenerate_subpath: bool,
    /// The direction caps alone are drawn along: x for a subpath of no
    /// length, as SVG gives it; a dash of no length may give the path's.
    degenerate_tangent: Vec2,
    /// Below this ratio of the turn's sine to its hypotenuse no join is
    /// drawn: twice the tolerance over the width.
    join_threshold: f64,
}

impl<'a> Stroker<'a> {
    /// A stroke of nothing yet, by `style` within `tolerance` and `bound`.
    fn new(style: &'a Stroke, tolerance: f64, bound: Bound) -> Self {
        Self {
            style,
            tolerance,
            bound,
            output: BezPath::new(),
            forward: Side::default(),
            backward: Side::default(),
            begun: false,
            start_point: Point::ORIGIN,
            start_normal: Vec2::ZERO,
            start_tangent: Vec2::ZERO,
            last_point: Point::ORIGIN,
            last_tangent: Vec2::ZERO,
            degenerate_subpath: false,
            degenerate_tangent: Vec2::ZERO,
            join_threshold: 2.0 * tolerance / style.width,
        }
    }

    /// Strokes every element `source` gives, until its end, and ends the
    /// last subpath.
    fn run(
        &mut self,
        mut source: impl FnMut() -> Result<Option<Element>, Refusal>,
    ) -> Result<(), Refusal> {
        while let Some(element) = source()? {
            self.element(element);
            self.within()?;
        }
        self.finish();
        self.within()
    }

    /// The path elements the outline holds now, and would hold of the
    /// subpath under way.
    fn held(&self) -> usize {
        let sides = if self.begun {
            self.forward.elements() + self.backward.elements()
        } else {
            0
        };
        self.output.elements().len() + sides
    }

    /// Refuses an outline past its bound.
    fn within(&self) -> Result<(), Refusal> {
        if self.held() > self.bound.elements() {
            Err(Refusal::StrokeBound(self.bound.elements()))
        } else {
            Ok(())
        }
    }

    /// Strokes one element.
    fn element(&mut self, element: Element) {
        let p0 = self.last_point;
        let join = self.style.join;
        match element {
            Element::Path(PathEl::MoveTo(p)) => {
                self.finish();
                self.start_point = p;
                self.last_point = p;
            }
            Element::Path(PathEl::LineTo(p1)) => {
                if p1 == p0 {
                    self.mark_degenerate(Vec2::ZERO);
                } else {
                    let tangent = p1 - p0;
                    self.join(join, tangent);
                    self.last_tangent = tangent;
                    self.line(tangent, p1);
                }
            }
            Element::Path(PathEl::QuadTo(p1, p2)) => {
                if p1 == p0 && p2 == p0 {
                    self.mark_degenerate(Vec2::ZERO);
                } else {
                    let q = QuadBez::new(p0, p1, p2);
                    let (tan0, tan1) = PathSeg::Quad(q).tangents();
                    self.join(join, tan0);
                    self.cubic(q.raise());
                    self.last_tangent = tan1;
                }
            }
            Element::Path(PathEl::CurveTo(p1, p2, p3)) => {
                if p1 == p0 && p2 == p0 && p3 == p0 {
                    self.mark_degenerate(Vec2::ZERO);
                } else {
                    let c = CubicBez::new(p0, p1, p2, p3);
                    let (tan0, tan1) = PathSeg::Cubic(c).tangents();
                    self.join(join, tan0);
                    self.cubic(c);
                    self.last_tangent = tan1;
                }
            }
            Element::Path(PathEl::ClosePath) => {
                if p0 == self.start_point {
                    self.mark_degenerate(Vec2::ZERO);
                } else {
                    let tangent = self.start_point - p0;
                    self.join(join, tangent);
                    self.last_tangent = tangent;
                    self.line(tangent, self.start_point);
                }
                self.finish_closed();
            }
            Element::Degenerate { point, tangent } => {
                self.last_point = point;
                self.mark_degenerate(tangent);
            }
        }
    }

    /// Ends an open subpath: its forward side, the end cap, its backward
    /// side reversed and the start cap, into the outline.
    fn finish(&mut self) {
        if !self.begun {
            // A subpath of no length strokes both its caps at its point.
            if !self.degenerate_subpath
                || self.style.start_cap == Cap::Butt && self.style.end_cap == Cap::Butt
            {
                return;
            }
            self.start_point = self.last_point;
            self.join(self.style.join, self.degenerate_tangent);
        }
        self.forward.write(&mut self.output);
        let return_point = self.backward.end();
        let d = self.last_point - return_point;
        match self.style.end_cap {
            Cap::Butt => self.output.line_to(return_point),
            Cap::Round => round_cap(&mut self.output, self.last_point, d),
            Cap::Square => square_cap(&mut self.output, false, self.last_point, d),
        }
        self.backward.write_reversed(&mut self.output);
        match self.style.start_cap {
            Cap::Butt => self.output.close_path(),
            Cap::Round => round_cap(&mut self.output, self.start_point, self.start_normal),
            Cap::Square => square_cap(&mut self.output, true, self.start_point, self.start_normal),
        }
        self.begun = false;
    }

    /// Ends a closed subpath: both sides, each closed, into the outline.
    fn finish_closed(&mut self) {
        if !self.begun {
            self.finish();
            return;
        }
        self.join(self.style.join, self.start_tangent);
        self.forward.write(&mut self.output);
        self.output.close_path();
        self.output.move_to(self.backward.end());
        self.backward.write_reversed(&mut self.output);
        self.output.close_path();
        self.begun = false;
    }

    /// Notes a segment of no length, which strokes caps where the subpath
    /// has nothing else; with no direction, SVG points them along x.
    fn mark_degenerate(&mut self, tangent: Vec2) {
        if !self.begun {
            self.degenerate_subpath = true;
            self.degenerate_tangent = if tangent.hypot2() > 0.0 {
                tangent
            } else {
                Vec2::new(1.0, 0.0)
            };
        }
    }

    /// Joins the stroke so far to a segment starting along `tangent`, or
    /// begins the sides where the subpath has none yet.
    fn join(&mut self, join: Join, tangent: Vec2) {
        let scale = 0.5 * self.style.width / tangent.hypot();
        let normal = scale * Vec2::new(-tangent.y, tangent.x);
        let p0 = self.last_point;
        if !self.begun {
            self.begun = true;
            self.degenerate_subpath = false;
            self.forward.begin(p0 - normal);
            self.backward.begin(p0 + normal);
            self.start_tangent = tangent;
            self.start_normal = normal;
            return;
        }
        let ab = self.last_tangent;
        let cd = tangent;
        let cross = ab.cross(cd);
        let dot = ab.dot(cd);
        let hypot = cross.hypot(dot);
        if dot <= 0.0 || cross.abs() >= hypot * self.join_threshold {
            match join {
                Join::Bevel => {
                    self.forward.line_to(p0 - normal);
                    self.backward.line_to(p0 + normal);
                }
                Join::Miter => {
                    if 2.0 * hypot < (hypot + dot) * self.style.miter_limit.powi(2) {
                        let last_scale = 0.5 * self.style.width / ab.hypot();
                        let last_normal = last_scale * Vec2::new(-ab.y, ab.x);
                        if cross > 0.0 {
                            let fp_last = p0 - last_normal;
                            let fp_this = p0 - normal;
                            let h = ab.cross(fp_this - fp_last) / cross;
                            let miter_point = fp_this - cd * h;
                            self.forward.line_to(miter_point);
                            self.backward.line_to(p0);
                        } else if cross < 0.0 {
                            let fp_last = p0 + last_normal;
                            let fp_this = p0 + normal;
                            let h = ab.cross(fp_this - fp_last) / cross;
                            let miter_point = fp_this - cd * h;
                            self.backward.line_to(miter_point);
                            self.forward.line_to(p0);
                        }
                    }
                    self.forward.line_to(p0 - normal);
                    self.backward.line_to(p0 + normal);
                }
                Join::Round => {
                    let angle = cross.atan2(dot);
                    if angle > 0.0 {
                        self.backward.line_to(p0 + normal);
                        round_join(p0, normal, angle, |p1, p2, p3| {
                            self.forward.curve_to(p1, p2, p3);
                        });
                    } else {
                        self.forward.line_to(p0 - normal);
                        round_join_reversed(p0, -normal, -angle, |p1, p2, p3| {
                            self.backward.curve_to(p1, p2, p3);
                        });
                    }
                }
            }
        }
    }

    /// Strokes a line along `tangent` to `p1`.
    fn line(&mut self, tangent: Vec2, p1: Point) {
        let scale = 0.5 * self.style.width / tangent.hypot();
        let normal = scale * Vec2::new(-tangent.y, tangent.x);
        self.forward.line_to(p1 - normal);
        self.backward.line_to(p1 + normal);
        self.last_point = p1;
    }

    /// Strokes a cubic: by its offsets on both sides, or as the lines it is
    /// where its control points lie on a line.
    fn cubic(&mut self, c: CubicBez) {
        const ENDPOINT_D: f64 = 0.01;
        // The direction of the chord, or the longer handle where the chord
        // is the shorter.
        let chord = c.p3 - c.p0;
        let mut chord_ref = chord;
        let mut chord_ref_hypot2 = chord_ref.hypot2();
        let d01 = c.p1 - c.p0;
        if d01.hypot2() > chord_ref_hypot2 {
            chord_ref = d01;
            chord_ref_hypot2 = chord_ref.hypot2();
        }
        let d23 = c.p3 - c.p2;
        if d23.hypot2() > chord_ref_hypot2 {
            chord_ref = d23;
            chord_ref_hypot2 = chord_ref.hypot2();
        }
        // The control points projected onto the chord.
        let p0 = c.p0.to_vec2().dot(chord_ref);
        let p1 = c.p1.to_vec2().dot(chord_ref);
        let p2 = c.p2.to_vec2().dot(chord_ref);
        let p3 = c.p3.to_vec2().dot(chord_ref);
        if p3 <= p0
            || p1 > p2
            || p1 < p0 + ENDPOINT_D * (p3 - p0)
            || p2 > p3 - ENDPOINT_D * (p3 - p0)
        {
            // Maybe a cusp inside.
            let x01 = d01.cross(chord_ref);
            let x23 = d23.cross(chord_ref);
            let x03 = chord.cross(chord_ref);
            let threshold = self.tolerance.powi(2) * chord_ref_hypot2;
            if x01 * x01 < threshold && x23 * x23 < threshold && x03 * x03 < threshold {
                // The control points are nearly on a line.
                let midpoint = c.p0.midpoint(c.p3);
                // The projection onto the chord, mapped back.
                let ref_vec = chord_ref / chord_ref_hypot2;
                let ref_point = midpoint - f64::midpoint(p0, p3) * ref_vec;
                self.linear(c, [p0, p1, p2, p3], ref_point, ref_vec);
                return;
            }
        }
        // Both sides at once; the forward side is the offset by minus half
        // the width.
        let room = self.bound.elements().saturating_sub(self.held());
        offset::offset_cubic_pair(
            c,
            0.5 * self.style.width,
            self.tolerance,
            &mut self.backward,
            &mut self.forward,
            room,
        );
        self.last_point = c.p3;
    }

    /// Strokes a cubic that is a line: through each of its cusps in turn,
    /// joined round, as the limit of a finite curvature (after Nehab).
    ///
    /// `p` holds the control points projected onto the chord; `ref_point`
    /// and `ref_vec` map a projection back into the path's space.
    fn linear(&mut self, c: CubicBez, p: [f64; 4], ref_point: Point, ref_vec: Vec2) {
        // Cusps right at the endpoints are dropped.
        const EPSILON: f64 = 1e-6;
        // The endpoints' tangents, for the joins to either side.
        let (tan0, tan1) = PathSeg::Cubic(c).tangents();
        self.last_tangent = tan0;
        let c0 = p[1] - p[0];
        let c1 = 2.0 * p[2] - 4.0 * p[1] + 2.0 * p[0];
        let c2 = p[3] - 3.0 * p[2] + 3.0 * p[1] - p[0];
        for t in solve_quadratic(c0, c1, c2) {
            if t > EPSILON && t < 1.0 - EPSILON {
                let mt = 1.0 - t;
                let z = mt * (mt * mt * p[0] + 3.0 * t * (mt * p[1] + t * p[2])) + t * t * t * p[3];
                let cusp = ref_point + z * ref_vec;
                let tangent = cusp - self.last_point;
                self.join(Join::Round, tangent);
                self.line(tangent, cusp);
                self.last_tangent = tangent;
            }
        }
        let tangent = c.p3 - self.last_point;
        self.join(Join::Round, tangent);
        self.line(tangent, c.p3);
        self.last_tangent = tangent;
        self.join(Join::Round, tan1);
    }
}

/// A round cap of the half width about `centre`, from `normal`'s side to
/// the other.
fn round_cap(out: &mut BezPath, centre: Point, normal: Vec2) {
    round_join(centre, normal, PI, |p1, p2, p3| out.curve_to(p1, p2, p3));
}

/// The arc of a round join about `centre` through `angle`, starting at
/// `centre - normal`, as cubics handed to `curve_to`.
fn round_join(centre: Point, normal: Vec2, angle: f64, curve_to: impl FnMut(Point, Point, Point)) {
    let a = Affine::new([normal.x, normal.y, -normal.y, normal.x, centre.x, centre.y]);
    arc_through(a, angle, curve_to);
}

/// [`round_join`] mirrored, for the backward side.
fn round_join_reversed(
    centre: Point,
    normal: Vec2,
    angle: f64,
    curve_to: impl FnMut(Point, Point, Point),
) {
    let a = Affine::new([normal.x, normal.y, normal.y, -normal.x, centre.x, centre.y]);
    arc_through(a, angle, curve_to);
}

/// The unit arc ending at the x axis' negative end after `angle`, mapped
/// by `a`, as cubics handed to `curve_to`.
fn arc_through(a: Affine, angle: f64, mut curve_to: impl FnMut(Point, Point, Point)) {
    let arc = Arc::new(Point::ORIGIN, (1.0, 1.0), PI - angle, angle, 0.0);
    arc.to_cubic_beziers(ROUND_TOLERANCE, |p1, p2, p3| {
        curve_to(a * p1, a * p2, a * p3);
    });
}

/// A square cap about `centre`, half the width past it; closed where it
/// ends the outline's subpath.
fn square_cap(out: &mut BezPath, close: bool, centre: Point, normal: Vec2) {
    let a = Affine::new([normal.x, normal.y, -normal.y, normal.x, centre.x, centre.y]);
    out.line_to(a * Point::new(1.0, 1.0));
    out.line_to(a * Point::new(-1.0, 1.0));
    if close {
        out.close_path();
    } else {
        out.line_to(a * Point::new(-1.0, 0.0));
    }
}
