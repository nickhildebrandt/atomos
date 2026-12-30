// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/stroke.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md): its dash iterator in the
// order that joins a closed subpath's last dash to its first; its bound,
// its refusals and its stop by the caller's budget are atomos's own, and
// so is the dash array refused where ISO 32000-2 makes it none.

//! The dash: a path cut into the pieces a dash array and its phase leave
//! (ISO 32000-2, 8.4.3.6), each a subpath of its own.
//!
//! The array is used in turn, dash and gap, twice over where it has an odd
//! count, from the phase on -- taken modulo the array's period, so that a
//! negative phase is the one ISO's rule of adding twice the sum makes --
//! and anew at each subpath. Lengths are measured along the path in its
//! own space, to a millionth. A closed subpath whose first piece starts on
//! a dash and whose last ends in one has the two joined into one piece.
//! A dash of no length is a move and a line to the same point, so that the
//! stroker caps it along the path's direction there.

use atomos_budget::Budget;

use super::{Bound, Element, Quantity, Refusal, finite, read};
use crate::{
    BezPath, CubicBez, Line, ParamCurve, ParamCurveArclen, PathEl, PathSeg, Point, QuadBez, Vec2,
};

/// How finely the lengths along the path are measured.
const DASH_ACCURACY: f64 = 1e-6;

/// Cuts `path` by the dash array `dashes` from the phase `dash_offset`:
/// the pieces, at most `bound`'s path elements; `path` itself where the
/// array is empty, a solid line, whatever the phase.
///
/// The dash checks `budget`'s request before each element of the path it
/// reads and each element it makes.
///
/// # Errors
///
/// [`Refusal::DashBound`] where the pieces would exceed `bound`, and
/// [`Refusal::Stopped`] once the request is stale; before any work, a dash
/// entry that is [`Refusal::NotFinite`] or [`Refusal::Negative`], a dash
/// period or phase that is not finite, and [`Refusal::DashOfNoLength`]; as
/// it reads, a point of the path or the length of a segment that is not
/// finite, and at the end pieces whose arithmetic left the range of `f64`.
///
/// # Examples
///
/// A line 10 long cut by dashes of 3 and gaps of 1:
///
/// ```
/// use atomos_budget::{Budget, Limits};
/// use atomos_geometry::{BezPath, Bound, PathEl, dash};
///
/// let mut line = BezPath::new();
/// line.move_to((0.0, 0.0));
/// line.line_to((10.0, 0.0));
/// let bound = Bound::new(64).expect("within the ceiling");
/// let budget = Budget::new(Limits::UNLIMITED);
/// let pieces = dash(line, 0.0, &[3.0, 1.0], bound, &budget)?;
/// let starts = pieces.elements().iter().filter(|e| matches!(e, PathEl::MoveTo(_)));
/// assert_eq!(starts.count(), 3);
/// # Ok::<(), atomos_geometry::Refusal>(())
/// ```
pub fn dash(
    path: impl IntoIterator<Item = PathEl>,
    dash_offset: f64,
    dashes: &[f64],
    bound: Bound,
    budget: &Budget,
) -> Result<BezPath, Refusal> {
    cut(&mut path.into_iter(), dash_offset, dashes, bound, budget)
}

/// The work of [`dash`], its path taken as a trait object: one copy of
/// the code for every kind of path.
fn cut(
    path: &mut dyn Iterator<Item = PathEl>,
    dash_offset: f64,
    dashes: &[f64],
    bound: Bound,
    budget: &Budget,
) -> Result<BezPath, Refusal> {
    meaningful(dash_offset, dashes)?;
    let mut dashing = Dashing::new(path, dash_offset, dashes, bound, budget);
    let mut pieces = BezPath::new();
    while let Some(element) = dashing.next_element()? {
        pieces.push(element.into_path_element());
    }
    finite(pieces)
}

/// Refuses a dash array or phase that has no meaning: an entry or the phase
/// not finite, an entry negative, the period not finite or nought.
pub(super) fn meaningful(dash_offset: f64, dashes: &[f64]) -> Result<(), Refusal> {
    for &entry in dashes {
        if !entry.is_finite() {
            return Err(Refusal::NotFinite(Quantity::DashEntry));
        }
        if entry < 0.0 {
            return Err(Refusal::Negative(Quantity::DashEntry));
        }
    }
    if !dash_offset.is_finite() {
        return Err(Refusal::NotFinite(Quantity::DashPhase));
    }
    if dashes.is_empty() {
        return Ok(());
    }
    let period = period(dashes);
    if !period.is_finite() {
        return Err(Refusal::NotFinite(Quantity::DashPeriod));
    }
    if period == 0.0 {
        return Err(Refusal::DashOfNoLength);
    }
    Ok(())
}

/// The length along the path after which the array repeats: the sum of its
/// entries, twice that for an odd count, which SVG and ISO 32000-2 alike
/// use twice over so that dashes and gaps never trade places.
fn period(dashes: &[f64]) -> f64 {
    let sum: f64 = dashes.iter().sum();
    if dashes.len() % 2 == 1 {
        2.0 * sum
    } else {
        sum
    }
}

/// Where the dash is in its work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DashState {
    /// It needs the next segment of the path.
    NeedInput,
    /// It holds back the subpath's first piece, which a closed subpath's
    /// last may join.
    ToStash,
    /// It hands each piece on as it is made.
    Working,
    /// It hands on what it held back.
    FromStash,
}

/// The dash of one path, as an iterator-to-iterator transformation over its
/// elements (kurbo's `DashIterator`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "kurbo's flags of the dash's state, each read on its own"
)]
pub(super) struct Dashing<'a> {
    /// The path.
    inner: &'a mut dyn Iterator<Item = PathEl>,
    /// Whose request is checked.
    budget: &'a Budget,
    /// The most path elements the dash may make.
    bound: Bound,
    /// The path elements it has made.
    made: usize,
    /// Whether the array is empty, so that the path is handed on whole.
    pass_through: bool,
    /// Whether the path has ended.
    input_done: bool,
    /// Whether a close of the subpath waits for the held-back piece.
    closepath_pending: bool,
    /// The dash array.
    dashes: &'a [f64],
    /// The entry under way.
    dash_ix: usize,
    /// The entry the phase starts in.
    init_dash_ix: usize,
    /// What the phase leaves of it.
    init_dash_remaining: f64,
    /// Whether it is a dash rather than a gap.
    init_is_active: bool,
    /// Whether the entry under way is a dash.
    is_active: bool,
    /// Where the dash is in its work.
    state: DashState,
    /// The segment under way.
    current_seg: PathSeg,
    /// How far into it the dash has got, as its parameter.
    t: f64,
    /// What is left of the entry under way.
    dash_remaining: f64,
    /// What is left of the segment, in length.
    seg_remaining: f64,
    /// Where the subpath starts.
    start_point: Point,
    /// Where the path has got to.
    last_point: Point,
    /// Whether the subpath has a segment yet.
    subpath_has_drawing: bool,
    /// Whether it has one of some length.
    subpath_has_nonzero_segment: bool,
    /// The subpath's first piece, held back.
    stash: Vec<Element>,
    /// The next of it to hand on.
    stash_ix: usize,
    /// Whether the next piece starts with a move.
    needs_moveto: bool,
}

impl<'a> Dashing<'a> {
    /// The dash of `inner` by `dashes` from `dash_offset`, whose meaning
    /// [`meaningful`] has checked, within `bound` and `budget`.
    pub(super) fn new(
        inner: &'a mut dyn Iterator<Item = PathEl>,
        dash_offset: f64,
        dashes: &'a [f64],
        bound: Bound,
        budget: &'a Budget,
    ) -> Self {
        let pass_through = dashes.is_empty();
        let (dash_ix, dash_remaining, is_active) = if pass_through {
            (0, 0.0, true)
        } else {
            // The phase taken into one period, then the entry it falls in.
            let dash_offset = dash_offset.rem_euclid(period(dashes));
            let mut dash_ix = 0;
            let mut dash_remaining = dashes[dash_ix] - dash_offset;
            let mut is_active = true;
            while dash_remaining < 0.0 || (dash_remaining == 0.0 && dashes[dash_ix] > 0.0) {
                dash_ix = (dash_ix + 1) % dashes.len();
                dash_remaining += dashes[dash_ix];
                is_active = !is_active;
            }
            (dash_ix, dash_remaining, is_active)
        };
        Self {
            inner,
            budget,
            bound,
            made: 0,
            pass_through,
            input_done: false,
            closepath_pending: false,
            dashes,
            dash_ix,
            init_dash_ix: dash_ix,
            init_dash_remaining: dash_remaining,
            init_is_active: is_active,
            is_active,
            state: DashState::NeedInput,
            current_seg: PathSeg::Line(Line::new(Point::ORIGIN, Point::ORIGIN)),
            t: 0.0,
            dash_remaining,
            seg_remaining: 0.0,
            start_point: Point::ORIGIN,
            last_point: Point::ORIGIN,
            subpath_has_drawing: false,
            subpath_has_nonzero_segment: false,
            stash: Vec::new(),
            stash_ix: 0,
            needs_moveto: true,
        }
    }

    /// The next element of the dash, counted against the bound once the
    /// request is found current; none at its end.
    pub(super) fn next_element(&mut self) -> Result<Option<Element>, Refusal> {
        let element = self.next_made()?;
        if element.is_some() {
            self.budget.check()?;
            self.made += 1;
            if self.made > self.bound.elements() {
                return Err(Refusal::DashBound(self.bound.elements()));
            }
        }
        Ok(element)
    }

    /// The next element of the dash.
    fn next_made(&mut self) -> Result<Option<Element>, Refusal> {
        if self.pass_through {
            return Ok(read(self.inner, self.budget)?.map(Element::Path));
        }
        loop {
            match self.state {
                DashState::NeedInput => {
                    self.get_input()?;
                    if self.input_done {
                        return Ok(None);
                    }
                    self.state = DashState::ToStash;
                }
                DashState::ToStash => {
                    if let Some(element) = self.step()? {
                        self.hold(element)?;
                    }
                }
                DashState::Working => {
                    if let Some(element) = self.step()? {
                        return Ok(Some(element));
                    }
                }
                DashState::FromStash => {
                    if let Some(element) = self.stash.get(self.stash_ix) {
                        self.stash_ix += 1;
                        return Ok(Some(*element));
                    }
                    self.stash.clear();
                    self.stash_ix = 0;
                    if self.input_done {
                        return Ok(None);
                    }
                    if self.closepath_pending {
                        self.closepath_pending = false;
                        self.state = DashState::NeedInput;
                    } else {
                        self.state = DashState::ToStash;
                    }
                }
            }
        }
    }

    /// Holds back `element` of the subpath's first piece; past the bound,
    /// as everything held back is handed on later, the dash is refused.
    fn hold(&mut self, element: Element) -> Result<(), Refusal> {
        self.stash.push(element);
        if self.stash.len() > self.bound.elements() {
            return Err(Refusal::DashBound(self.bound.elements()));
        }
        Ok(())
    }

    /// Turns to the next entry of the array.
    fn advance_dash_phase(&mut self) {
        self.is_active = !self.is_active;
        self.dash_ix += 1;
        if self.dash_ix == self.dashes.len() {
            self.dash_ix = 0;
        }
        self.dash_remaining = self.dashes[self.dash_ix];
    }

    /// Forgets what the subpath had.
    fn reset_subpath_tracking(&mut self) {
        self.subpath_has_drawing = false;
        self.subpath_has_nonzero_segment = false;
    }

    /// Takes the path's next segment, or its end.
    fn get_input(&mut self) -> Result<(), Refusal> {
        loop {
            if self.closepath_pending {
                self.handle_closepath()?;
                break;
            }
            let Some(next) = read(self.inner, self.budget)? else {
                self.input_done = true;
                self.state = DashState::FromStash;
                return Ok(());
            };
            let p0 = self.last_point;
            match next {
                PathEl::MoveTo(p) => {
                    if !self.stash.is_empty() {
                        self.state = DashState::FromStash;
                    }
                    self.start_point = p;
                    self.last_point = p;
                    self.reset_subpath_tracking();
                    self.reset_phase();
                    continue;
                }
                PathEl::LineTo(p1) => {
                    let l = Line::new(p0, p1);
                    self.seg_remaining = l.arclen(DASH_ACCURACY);
                    self.current_seg = PathSeg::Line(l);
                    self.last_point = p1;
                }
                PathEl::QuadTo(p1, p2) => {
                    let q = QuadBez::new(p0, p1, p2);
                    self.seg_remaining = q.arclen(DASH_ACCURACY);
                    self.current_seg = PathSeg::Quad(q);
                    self.last_point = p2;
                }
                PathEl::CurveTo(p1, p2, p3) => {
                    let c = CubicBez::new(p0, p1, p2, p3);
                    self.seg_remaining = c.arclen(DASH_ACCURACY);
                    self.current_seg = PathSeg::Cubic(c);
                    self.last_point = p3;
                }
                PathEl::ClosePath => {
                    if p0 == self.start_point && self.subpath_has_nonzero_segment {
                        self.closepath_pending = true;
                        self.handle_closepath()?;
                        break;
                    } else if p0 == self.start_point && self.subpath_has_drawing {
                        // The segments of no length drawn already stand for
                        // this closed subpath of no length.
                        continue;
                    }
                    // The closing line, or one of no length where the close
                    // alone makes the subpath one of no length.
                    let l = Line::new(p0, self.start_point);
                    self.seg_remaining = l.arclen(DASH_ACCURACY);
                    self.current_seg = PathSeg::Line(l);
                    self.last_point = self.start_point;
                    self.closepath_pending = p0 != self.start_point;
                }
            }
            // A length beyond f64's range is no length to step along.
            if !self.seg_remaining.is_finite() {
                return Err(Refusal::NotFinite(Quantity::Length));
            }
            self.subpath_has_drawing = true;
            self.subpath_has_nonzero_segment |= self.seg_remaining > 0.0;
            break;
        }
        self.t = 0.0;
        Ok(())
    }

    /// Moves along the path to the next event: the end of an entry or of
    /// the segment.
    fn step(&mut self) -> Result<Option<Element>, Refusal> {
        let mut result = None;
        if self.state == DashState::ToStash && self.needs_moveto {
            self.needs_moveto = false;
            if self.is_active {
                result = Some(Element::Path(PathEl::MoveTo(self.current_seg.start())));
            } else {
                self.state = DashState::Working;
            }
        } else if self.dash_remaining < self.seg_remaining {
            // The next event ends the entry.
            let seg = self.current_seg.subsegment(self.t..1.0);
            let t1 = seg.inv_arclen(self.dash_remaining, DASH_ACCURACY);
            if self.is_active {
                let subseg = seg.subsegment(0.0..t1);
                result = Some(if self.dash_remaining == 0.0 {
                    Element::Degenerate {
                        point: subseg.start(),
                        tangent: seg.tangents().0,
                    }
                } else {
                    Element::Path(subseg.as_path_el())
                });
                self.state = DashState::Working;
            } else {
                result = Some(Element::Path(PathEl::MoveTo(seg.eval(t1))));
            }
            self.t += t1 * (1.0 - self.t);
            self.seg_remaining -= self.dash_remaining;
            self.advance_dash_phase();
        } else {
            let was_active = self.is_active;
            // A dash of no length on a segment of no length has no direction
            // yet: it is made without one and kept pending, so that the next
            // segment makes it again with its start's tangent.
            let pending_dot = self.dash_remaining == 0.0 && self.seg_remaining == 0.0;
            if self.is_active {
                let seg = self.current_seg.subsegment(self.t..1.0);
                result = Some(if pending_dot {
                    Element::Degenerate {
                        point: seg.start(),
                        tangent: Vec2::ZERO,
                    }
                } else {
                    Element::Path(seg.as_path_el())
                });
            }
            self.dash_remaining -= self.seg_remaining;
            if was_active && self.dash_remaining <= 0.0 && !pending_dot {
                self.advance_dash_phase();
            }
            self.get_input()?;
        }
        Ok(result)
    }

    /// Closes the subpath: joins its last piece to its first where both
    /// are dashes, and starts the array anew.
    fn handle_closepath(&mut self) -> Result<(), Refusal> {
        let first_dash_is_degenerate =
            matches!(self.stash.get(1), Some(Element::Degenerate { .. }));
        if self.state == DashState::ToStash {
            // Round without breaking a dash: the subpath is handed on whole.
            self.hold(Element::Path(PathEl::ClosePath))?;
        } else if self.is_active && !first_dash_is_degenerate {
            // Joined to the piece held back, whose move is skipped.
            self.stash_ix = 1;
        }
        self.state = DashState::FromStash;
        self.reset_subpath_tracking();
        self.reset_phase();
        Ok(())
    }

    /// Starts the array anew at the phase.
    fn reset_phase(&mut self) {
        self.dash_ix = self.init_dash_ix;
        self.dash_remaining = self.init_dash_remaining;
        self.is_active = self.init_is_active;
        self.needs_moveto = true;
    }
}
