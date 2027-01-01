// SPDX-License-Identifier: Apache-2.0

//! The geometric check every drawing passes before it is written
//! (decision 0314 section 7): no text on another text or on a node not its
//! own, no line through a node it does not end at, through a cluster's
//! heading or through a text not its own, no two lines running together,
//! every text inside its box and every member inside its cluster, no node
//! or cluster over another, the drawing within its caller's width -- and
//! the lines' crossings counted, which a layout may not always avoid (a
//! plan that contains K3,3 is drawn with one at least).
//!
//! A drawing that breaks a rule is refused with every finding, each naming
//! its [`Rule`] and the elements that break it ([`Refusal`]); a drawing
//! that keeps them all is [`Checked`], the one form the writer takes. A
//! layout's defect is an error its caller sees, never a picture nobody
//! looked at.
//!
//! The pairs a rule asks about are found by a sweep along the x axis
//! (sweep and prune): every box, line box and straight piece of a line, by
//! its extent grown by [`RUN_DISTANCE`], sorted by its left edge; a shape
//! is paired with the shapes still open when it begins whose extents meet
//! its own. So the check's work grows with the shapes and the pairs that
//! are near each other, not with the square of the shapes, and each pair
//! is judged exactly on the grid ([`crate::geometry`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::drawing::{Drawing, ElementId, Line, MARGIN};
use crate::geometry::{Length, Point, Rectangle, Segment, alignment, orientation};
use crate::text::Text;

/// How near two lines may run along each other, at most: 3 pixels.
pub const RUN_DISTANCE: Length = Length::whole(3);

/// How long two lines may run within [`RUN_DISTANCE`] of each other before
/// a reader can no longer tell them apart: 15 pixels.
pub const RUN_LENGTH: Length = Length::whole(15);

/// How far around an element two lines both end at they may run together:
/// 12 pixels, where lines converge on what they join.
pub const CONVERGENCE: Length = Length::whole(12);

/// A rule of the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// A text lies over another text.
    TextOverText,
    /// A text lies over a node that is not its own.
    TextOverNode,
    /// A line passes through a node it does not end at.
    LineThroughNode,
    /// A line passes through a cluster's heading.
    LineThroughHeading,
    /// A line passes through a text not its own.
    LineThroughText,
    /// Two lines run within [`RUN_DISTANCE`] of each other for
    /// [`RUN_LENGTH`] or more.
    LinesRunTogether,
    /// A node's text, or a cluster's heading, reaches outside its box.
    TextOutsideBox,
    /// A node lies over another node.
    NodeOverNode,
    /// A member of a cluster reaches outside it.
    MemberOutsideCluster,
    /// A node or a cluster that is not a member of a cluster lies over it.
    StrangerInCluster,
    /// A cluster holds itself, through its members.
    ClusterWithinItself,
    /// An element names an element the drawing does not have: a line's
    /// end or a cluster's member.
    UnknownElement,
    /// A cluster lists a line among its members, which are nodes and
    /// clusters alone: a box holds them, and nothing holds a line in it.
    LineAsMember,
    /// A line has fewer than two corners apart: it draws no stroke.
    LineWithoutLength,
    /// The drawing is wider than its caller's bound.
    WiderThanBound,
}

impl Rule {
    /// Every rule, in the order of the variants.
    pub const ALL: [Self; 15] = [
        Self::TextOverText,
        Self::TextOverNode,
        Self::LineThroughNode,
        Self::LineThroughHeading,
        Self::LineThroughText,
        Self::LinesRunTogether,
        Self::TextOutsideBox,
        Self::NodeOverNode,
        Self::MemberOutsideCluster,
        Self::StrangerInCluster,
        Self::ClusterWithinItself,
        Self::UnknownElement,
        Self::LineAsMember,
        Self::LineWithoutLength,
        Self::WiderThanBound,
    ];

    /// The rule's name, as a finding says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::TextOverText => "text-over-text",
            Self::TextOverNode => "text-over-node",
            Self::LineThroughNode => "line-through-node",
            Self::LineThroughHeading => "line-through-heading",
            Self::LineThroughText => "line-through-text",
            Self::LinesRunTogether => "lines-run-together",
            Self::TextOutsideBox => "text-outside-box",
            Self::NodeOverNode => "node-over-node",
            Self::MemberOutsideCluster => "member-outside-cluster",
            Self::StrangerInCluster => "stranger-in-cluster",
            Self::ClusterWithinItself => "cluster-within-itself",
            Self::UnknownElement => "unknown-element",
            Self::LineAsMember => "line-as-member",
            Self::LineWithoutLength => "line-without-length",
            Self::WiderThanBound => "wider-than-bound",
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TextOverText => "a text lies over another text",
            Self::TextOverNode => "a text lies over a node not its own",
            Self::LineThroughNode => "a line passes through a node it does not end at",
            Self::LineThroughHeading => "a line passes through a cluster's heading",
            Self::LineThroughText => "a line passes through a text not its own",
            Self::LinesRunTogether => {
                "two lines run together, 3 pixels apart or less for 15 pixels or more"
            }
            Self::TextOutsideBox => "a text reaches outside its box",
            Self::NodeOverNode => "a node lies over another node",
            Self::MemberOutsideCluster => "a member of a cluster reaches outside it",
            Self::StrangerInCluster => "an element that is no member of a cluster lies over it",
            Self::ClusterWithinItself => "a cluster holds itself through its members",
            Self::UnknownElement => "an element names one the drawing does not have",
            Self::LineAsMember => {
                "a cluster lists a line as its member, which only a node or a cluster can be"
            }
            Self::LineWithoutLength => "a line has fewer than two corners apart",
            Self::WiderThanBound => "the drawing is wider than its bound",
        })
    }
}

/// What a finding is about: an element, or a text of one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// An element, by its id.
    Element(ElementId),
    /// A text, by its element and what it says.
    Text {
        /// The element whose text it is.
        owner: ElementId,
        /// What it says.
        content: String,
    },
    /// An id an element names that no element has.
    Missing(String),
}

impl fmt::Display for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Element(id) => write!(formatter, "{id}"),
            Self::Text { owner, content } => write!(formatter, "{content:?} of {owner}"),
            Self::Missing(id) => write!(formatter, "{id}, which it does not have"),
        }
    }
}

/// A rule broken, and what breaks it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Finding {
    /// The rule.
    pub rule: Rule,
    /// What breaks it, in the order the rule names them.
    pub subjects: Vec<Subject>,
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subjects: Vec<String> = self.subjects.iter().map(ToString::to_string).collect();
        write!(
            formatter,
            "{} ({}): {}",
            self.rule.word(),
            self.rule,
            subjects.join("; ")
        )
    }
}

atomos_error::error! {
    /// A drawing the check refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusal {
        /// The figure refused.
        pub figure: ElementId,
        /// Every finding, ordered by its rule and its subjects.
        pub findings: Vec<Finding>,
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (figure, times) = (&self.figure, self.findings.len());
        let lead = format!("the figure {figure} breaks the drawing's rules {times} time(s):");
        formatter.write_str(&lead)?;
        for finding in &self.findings {
            write!(formatter, "\n- {finding}")?;
        }
        Ok(())
    }
}

/// Where two lines cross.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Crossing {
    /// The two lines, in the order the drawing holds them.
    pub lines: (ElementId, ElementId),
    /// Where they cross, on the grid.
    pub at: Point,
}

/// A drawing that passed the check, framed: what the writer takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    drawing: Drawing,
    width: Length,
    height: Length,
    crossings: Vec<Crossing>,
}

impl Checked {
    /// The drawing.
    #[must_use]
    pub const fn drawing(&self) -> &Drawing {
        &self.drawing
    }

    /// Its frame's width: what it draws and the margin on either side.
    #[must_use]
    pub const fn width(&self) -> Length {
        self.width
    }

    /// Its frame's height.
    #[must_use]
    pub const fn height(&self) -> Length {
        self.height
    }

    /// Where its lines cross, in the order of the lines and then along the
    /// first.
    #[must_use]
    pub fn crossings(&self) -> &[Crossing] {
        &self.crossings
    }
}

/// What a text belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Node(usize),
    Heading(usize),
    Line(usize),
}

/// A shape the sweep pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Node(usize),
    Cluster(usize),
    Text(Owner, usize),
    Piece(usize, Segment),
}

/// `drawing` framed and judged: [`Drawing::check`].
pub(crate) fn judged(mut drawing: Drawing) -> Result<Checked, Refusal> {
    let (width, height) = match drawing.extent() {
        Some(extent) => {
            drawing.translate(MARGIN - extent.left(), MARGIN - extent.top());
            (
                extent.width() + MARGIN.times(2),
                extent.height() + MARGIN.times(2),
            )
        }
        None => (MARGIN.times(2), MARGIN.times(2)),
    };
    let mut findings = BTreeSet::new();
    if width > drawing.bound() {
        findings.insert(Finding {
            rule: Rule::WiderThanBound,
            subjects: vec![Subject::Element(drawing.figure().clone())],
        });
    }
    let within = membership(&drawing, &mut findings);
    references(&drawing, &mut findings);
    for line in drawing
        .lines()
        .iter()
        .filter(|line| line.segments().is_empty())
    {
        findings.insert(Finding {
            rule: Rule::LineWithoutLength,
            subjects: vec![Subject::Element(line.id.clone())],
        });
    }
    containment(&drawing, &mut findings);
    let crossings = pairs(&drawing, &within, &mut findings);
    if findings.is_empty() {
        Ok(Checked {
            drawing,
            width,
            height,
            crossings,
        })
    } else {
        Err(Refusal {
            figure: drawing.figure().clone(),
            findings: findings.into_iter().collect(),
        })
    }
}

/// Each element's clusters, its own and theirs up to the outermost; and a
/// finding for each cluster that holds itself.
fn membership(
    drawing: &Drawing,
    findings: &mut BTreeSet<Finding>,
) -> BTreeMap<ElementId, BTreeSet<ElementId>> {
    let mut direct: BTreeMap<&ElementId, Vec<&ElementId>> = BTreeMap::new();
    for cluster in drawing.clusters() {
        for member in &cluster.members {
            direct.entry(member).or_default().push(&cluster.id);
        }
    }
    let mut within = BTreeMap::new();
    for element in direct.keys() {
        let mut reached = BTreeSet::new();
        let mut open: Vec<&ElementId> = direct.get(element).cloned().unwrap_or_default();
        while let Some(cluster) = open.pop() {
            if reached.insert(cluster.clone()) {
                open.extend(direct.get(cluster).into_iter().flatten().copied());
            }
        }
        if reached.contains(*element) {
            findings.insert(Finding {
                rule: Rule::ClusterWithinItself,
                subjects: vec![Subject::Element((*element).clone())],
            });
        }
        within.insert((*element).clone(), reached);
    }
    within
}

/// A finding for each id a line's end or a cluster's member names that no
/// element of the drawing has, and for each member that is a line.
fn references(drawing: &Drawing, findings: &mut BTreeSet<Finding>) {
    for cluster in drawing.clusters() {
        for line in drawing
            .lines()
            .iter()
            .filter(|line| cluster.members.contains(&line.id))
        {
            findings.insert(Finding {
                rule: Rule::LineAsMember,
                subjects: vec![
                    Subject::Element(cluster.id.clone()),
                    Subject::Element(line.id.clone()),
                ],
            });
        }
    }
    let named = drawing
        .lines()
        .iter()
        .flat_map(|line| line.ends().map(move |end| (&line.id, end)))
        .chain(drawing.clusters().iter().flat_map(|cluster| {
            cluster
                .members
                .iter()
                .map(move |member| (&cluster.id, member))
        }));
    for (by, id) in named {
        if !drawing.has(id) {
            findings.insert(Finding {
                rule: Rule::UnknownElement,
                subjects: vec![
                    Subject::Element(by.clone()),
                    Subject::Missing(id.word().to_owned()),
                ],
            });
        }
    }
}

/// A finding for each text outside its box and each member outside its
/// cluster.
fn containment(drawing: &Drawing, findings: &mut BTreeSet<Finding>) {
    for node in drawing.nodes() {
        for text in node
            .texts
            .iter()
            .filter(|text| !node.rectangle.contains(&text.line_box()))
        {
            findings.insert(Finding {
                rule: Rule::TextOutsideBox,
                subjects: vec![text_subject(&node.id, text)],
            });
        }
    }
    let boxes: BTreeMap<&ElementId, Rectangle> = drawing
        .nodes()
        .iter()
        .map(|node| (&node.id, node.rectangle))
        .chain(
            drawing
                .clusters()
                .iter()
                .map(|cluster| (&cluster.id, cluster.rectangle)),
        )
        .collect();
    for cluster in drawing.clusters() {
        if !cluster.rectangle.contains(&cluster.heading.line_box()) {
            findings.insert(Finding {
                rule: Rule::TextOutsideBox,
                subjects: vec![text_subject(&cluster.id, &cluster.heading)],
            });
        }
        for member in &cluster.members {
            if boxes
                .get(member)
                .is_some_and(|rectangle| !cluster.rectangle.contains(rectangle))
            {
                findings.insert(Finding {
                    rule: Rule::MemberOutsideCluster,
                    subjects: vec![
                        Subject::Element(member.clone()),
                        Subject::Element(cluster.id.clone()),
                    ],
                });
            }
        }
    }
}

fn text_subject(owner: &ElementId, text: &Text) -> Subject {
    Subject::Text {
        owner: owner.clone(),
        content: text.content().to_owned(),
    }
}

/// Every shape of the drawing with its extent.
fn shapes(drawing: &Drawing) -> Vec<(Rectangle, Shape)> {
    let mut shapes = Vec::new();
    for (index, node) in drawing.nodes().iter().enumerate() {
        shapes.push((node.rectangle, Shape::Node(index)));
        for (text, written) in node.texts.iter().enumerate() {
            shapes.push((written.line_box(), Shape::Text(Owner::Node(index), text)));
        }
    }
    for (index, cluster) in drawing.clusters().iter().enumerate() {
        shapes.push((cluster.rectangle, Shape::Cluster(index)));
        shapes.push((
            cluster.heading.line_box(),
            Shape::Text(Owner::Heading(index), 0),
        ));
    }
    for (index, line) in drawing.lines().iter().enumerate() {
        for segment in line.segments() {
            shapes.push((segment.extent(), Shape::Piece(index, segment)));
        }
        for (text, written) in line.labels.iter().enumerate() {
            shapes.push((written.line_box(), Shape::Text(Owner::Line(index), text)));
        }
    }
    shapes
}

/// Every pair of `shapes` whose extents, grown by [`RUN_DISTANCE`], meet:
/// a sweep along the x axis.
fn near(shapes: &[(Rectangle, Shape)]) -> Vec<(usize, usize)> {
    let grown: Vec<Rectangle> = shapes
        .iter()
        .map(|(rectangle, _)| rectangle.inflated(RUN_DISTANCE))
        .collect();
    let mut order: Vec<usize> = (0..shapes.len()).collect();
    order.sort_by_key(|index| (grown[*index].left(), *index));
    let mut open: Vec<usize> = Vec::new();
    let mut pairs = Vec::new();
    for index in order {
        let rectangle = grown[index];
        open.retain(|other| grown[*other].right() >= rectangle.left());
        for other in &open {
            if grown[*other].meets(&rectangle) {
                pairs.push(((*other).min(index), (*other).max(index)));
            }
        }
        open.push(index);
    }
    pairs.sort_unstable();
    pairs
}

/// Judges every pair of shapes near each other, adding a finding for each
/// rule a pair breaks; the crossings of the lines.
fn pairs(
    drawing: &Drawing,
    within: &BTreeMap<ElementId, BTreeSet<ElementId>>,
    findings: &mut BTreeSet<Finding>,
) -> Vec<Crossing> {
    let shapes = shapes(drawing);
    let mut crossings: BTreeMap<(usize, usize), Vec<(f64, f64)>> = BTreeMap::new();
    let mut together: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (first, second) in near(&shapes) {
        let (mut one, mut two) = (shapes[first], shapes[second]);
        if rank(two.1) < rank(one.1) {
            std::mem::swap(&mut one, &mut two);
        }
        if let ((_, Shape::Piece(left, piece)), (_, Shape::Piece(right, other))) = (one, two) {
            if left == right || attached(&drawing.lines()[left], &drawing.lines()[right]) {
                continue;
            }
            let lines = (left.min(right), left.max(right));
            together.insert(lines);
            if let Some(at) = piece.crossing(&other) {
                crossings.entry(lines).or_default().push(at);
            }
            continue;
        }
        Judge {
            drawing,
            within,
            findings: &mut *findings,
        }
        .pair(one, two);
    }
    for &(left, right) in &together {
        let (one, two) = (&drawing.lines()[left], &drawing.lines()[right]);
        for at in turns_across(one, two).into_iter().chain(
            turns_across(two, one)
                .into_iter()
                .filter(|at| !bends_with(one, *at)),
        ) {
            crossings
                .entry((left, right))
                .or_default()
                .push((at.x.in_pixels(), at.y.in_pixels()));
        }
        if run_together(drawing, one, two) || run_together(drawing, two, one) {
            findings.insert(Finding {
                rule: Rule::LinesRunTogether,
                subjects: vec![
                    Subject::Element(one.id.clone()),
                    Subject::Element(two.id.clone()),
                ],
            });
        }
    }
    let mut found = Vec::new();
    for ((left, right), points) in crossings {
        // Each crossing is seen once: a proper one inside two pieces, a turn
        // at its joint; two on the grid's one point are one.
        let kept: BTreeSet<Point> = points
            .into_iter()
            .map(|(x, y)| Point::new(Length::pixels(x), Length::pixels(y)))
            .collect();
        for at in kept {
            found.push(Crossing {
                lines: (
                    drawing.lines()[left].id.clone(),
                    drawing.lines()[right].id.clone(),
                ),
                at,
            });
        }
    }
    found
}

/// The order a pair of shapes is judged in: nodes, clusters, texts, then
/// pieces of lines.
const fn rank(shape: Shape) -> u8 {
    match shape {
        Shape::Node(_) => 0,
        Shape::Cluster(_) => 1,
        Shape::Text(..) => 2,
        Shape::Piece(..) => 3,
    }
}

/// Whether one of the lines ends on the other: a stub on its bus.
fn attached(one: &Line, two: &Line) -> bool {
    one.ends().any(|end| *end == two.id) || two.ends().any(|end| *end == one.id)
}

/// Where `one` crosses `two` at a joint of its own -- a turn on `two`'s
/// way, or on a joint of `two`'s -- which no two pieces cross properly:
/// where the pieces before and after the joint lie on either side of
/// `two`. Exact: the sides are signs of orientations on the grid. A joint
/// where `one` runs on along `two`, or where `two` ends, is no crossing.
fn turns_across(one: &Line, two: &Line) -> Vec<Point> {
    let theirs = two.path();
    let pieces = two.segments();
    let mut found = Vec::new();
    let path = one.path();
    let joints = path
        .iter()
        .zip(path.iter().skip(1))
        .zip(path.iter().skip(2));
    for ((&before, &at), &after) in joints {
        if let Some(index) = theirs.iter().position(|point| *point == at) {
            let neighbours = index
                .checked_sub(1)
                .and_then(|previous| theirs.get(previous))
                .zip(theirs.get(index + 1));
            if let Some((&their_before, &their_after)) = neighbours
                && separated(at, (before, after), (their_before, their_after))
            {
                found.push(at);
            }
            continue;
        }
        let side =
            |piece: &Segment, point: Point| orientation(piece.from, piece.to, point).signum();
        if pieces.iter().any(|piece| {
            orientation(piece.from, piece.to, at) == 0
                && alignment(at, piece.from, piece.to) < 0
                && side(piece, before) * side(piece, after) < 0
        }) {
            found.push(at);
        }
    }
    found
}

/// Whether, about their shared joint `at`, the ways to `ours` lie on
/// either side of the ways to `theirs`: one inside the angle turning from
/// the first of `theirs` to the second, the other outside. No: where one
/// of ours runs along one of theirs, or theirs turn back on themselves,
/// a spike that only touches.
fn separated(at: Point, ours: (Point, Point), theirs: (Point, Point)) -> bool {
    let (from, to) = theirs;
    let along = |way: Point, point: Point| {
        orientation(at, way, point) == 0 && alignment(at, way, point) > 0
    };
    if along(from, to)
        || [ours.0, ours.1]
            .iter()
            .any(|point| along(from, *point) || along(to, *point))
    {
        return false;
    }
    let inside = |point: Point| {
        if orientation(at, from, to) > 0 {
            orientation(at, from, point) > 0 && orientation(at, point, to) > 0
        } else {
            !(orientation(at, to, point) >= 0 && orientation(at, point, from) >= 0)
        }
    };
    inside(ours.0) != inside(ours.1)
}

/// Whether `point` is a joint of `line`'s: a point of its way but its
/// ends.
fn bends_with(line: &Line, point: Point) -> bool {
    let path = line.path();
    path.iter()
        .skip(1)
        .take(path.len().saturating_sub(2))
        .any(|joint| *joint == point)
}

/// Whether `one` runs within [`RUN_DISTANCE`] of `two` for [`RUN_LENGTH`]
/// or more, measured along `one` in steps of at most [`RUN_DISTANCE`],
/// away from the elements both end at: within [`CONVERGENCE`] of a node's
/// or a cluster's box, or of a line's way -- a bus both join -- they may
/// converge.
fn run_together(drawing: &Drawing, one: &Line, two: &Line) -> bool {
    let ends: Vec<&ElementId> = one
        .ends()
        .filter(|end| two.ends().any(|other| other == *end))
        .collect();
    let joined = |id: &ElementId| ends.contains(&id);
    let boxes: Vec<Rectangle> = drawing
        .nodes()
        .iter()
        .filter(|node| joined(&node.id))
        .map(|node| node.rectangle)
        .chain(
            drawing
                .clusters()
                .iter()
                .filter(|cluster| joined(&cluster.id))
                .map(|cluster| cluster.rectangle),
        )
        .map(|rectangle| rectangle.inflated(CONVERGENCE))
        .collect();
    let ways: Vec<Segment> = drawing
        .lines()
        .iter()
        .filter(|line| joined(&line.id))
        .flat_map(Line::segments)
        .collect();
    let converging = |sample: Point, at: (f64, f64)| {
        boxes.iter().any(|rectangle| rectangle.holds(sample))
            || ways
                .iter()
                .any(|way| way.distance(at) <= CONVERGENCE.in_pixels())
    };
    let theirs = two.segments();
    let step = RUN_DISTANCE.in_pixels();
    let mut run = 0.0_f64;
    let mut longest = 0.0_f64;
    // Whether the sample before was close: a run is the way from its first
    // close sample to its last, so a step counts only between two.
    let mut was_close = false;
    for piece in one.segments() {
        let length = piece.length();
        let steps = (length / step).ceil().max(1.0);
        let mut taken = 0.0;
        while taken <= steps {
            let (x, y) = piece.at(taken / steps);
            let sample = Point::new(Length::pixels(x), Length::pixels(y));
            let close = !converging(sample, (x, y))
                && theirs
                    .iter()
                    .any(|segment| segment.distance((x, y)) <= RUN_DISTANCE.in_pixels());
            if close {
                // A piece's first sample is the one before's last.
                if was_close && taken > 0.0 {
                    run += length / steps;
                }
                longest = longest.max(run);
            } else {
                run = 0.0;
            }
            was_close = close;
            taken += 1.0;
        }
    }
    longest >= RUN_LENGTH.in_pixels()
}

/// A judge of one pair of shapes that are not both pieces of lines.
struct Judge<'a> {
    drawing: &'a Drawing,
    within: &'a BTreeMap<ElementId, BTreeSet<ElementId>>,
    findings: &'a mut BTreeSet<Finding>,
}

impl Judge<'_> {
    fn found(&mut self, rule: Rule, subjects: Vec<Subject>) {
        self.findings.insert(Finding { rule, subjects });
    }

    fn text(&self, owner: Owner, index: usize) -> (&ElementId, &Text) {
        match owner {
            Owner::Node(node) => {
                let node = &self.drawing.nodes()[node];
                (&node.id, &node.texts[index])
            }
            Owner::Heading(cluster) => {
                let cluster = &self.drawing.clusters()[cluster];
                (&cluster.id, &cluster.heading)
            }
            Owner::Line(line) => {
                let line = &self.drawing.lines()[line];
                (&line.id, &line.labels[index])
            }
        }
    }

    /// Whether a text of `owner` is judged against the line `line` on its
    /// own: a heading's and a line's always, a node's where the line ends
    /// at that node -- one that does not is through the node first.
    fn ends_at_owner(&self, owner: Owner, line: usize) -> bool {
        match owner {
            Owner::Node(node) => {
                let id = &self.drawing.nodes()[node].id;
                self.drawing.lines()[line].ends().any(|end| end == id)
            }
            Owner::Heading(_) | Owner::Line(_) => true,
        }
    }

    /// Whether `element` is a member of `cluster`, or of a cluster within
    /// it.
    fn member(&self, element: &ElementId, cluster: &ElementId) -> bool {
        self.within
            .get(element)
            .is_some_and(|clusters| clusters.contains(cluster))
    }

    /// Judges `first` and `second`, a pair of shapes in [`rank`]'s order
    /// that are not both pieces of lines.
    fn pair(mut self, first: (Rectangle, Shape), second: (Rectangle, Shape)) {
        let ((one, a), (two, b)) = (first, second);
        match (a, b) {
            (Shape::Node(first), Shape::Node(second)) => {
                if one.overlaps(&two) {
                    let nodes = self.drawing.nodes();
                    let subjects = vec![
                        Subject::Element(nodes[first].id.clone()),
                        Subject::Element(nodes[second].id.clone()),
                    ];
                    self.found(Rule::NodeOverNode, subjects);
                }
            }
            (Shape::Node(node), Shape::Cluster(cluster)) => {
                let (node, cluster) = (
                    &self.drawing.nodes()[node].id,
                    &self.drawing.clusters()[cluster].id,
                );
                if one.overlaps(&two) && !self.member(node, cluster) {
                    let subjects = vec![
                        Subject::Element(node.clone()),
                        Subject::Element(cluster.clone()),
                    ];
                    self.found(Rule::StrangerInCluster, subjects);
                }
            }
            (Shape::Node(node), Shape::Text(owner, index)) => {
                if one.overlaps(&two) && owner != Owner::Node(node) {
                    let id = self.drawing.nodes()[node].id.clone();
                    let (by, text) = self.text(owner, index);
                    let subjects = vec![text_subject(by, text), Subject::Element(id)];
                    self.found(Rule::TextOverNode, subjects);
                }
            }
            (Shape::Node(node), Shape::Piece(line, piece)) => {
                let (node, line) = (&self.drawing.nodes()[node], &self.drawing.lines()[line]);
                if piece.enters(&node.rectangle) && !line.ends().any(|end| *end == node.id) {
                    let subjects = vec![
                        Subject::Element(line.id.clone()),
                        Subject::Element(node.id.clone()),
                    ];
                    self.found(Rule::LineThroughNode, subjects);
                }
            }
            (Shape::Cluster(first), Shape::Cluster(second)) => {
                let clusters = self.drawing.clusters();
                let (first, second) = (&clusters[first].id, &clusters[second].id);
                if one.overlaps(&two) && !self.member(first, second) && !self.member(second, first)
                {
                    let subjects = vec![
                        Subject::Element(first.clone()),
                        Subject::Element(second.clone()),
                    ];
                    self.found(Rule::StrangerInCluster, subjects);
                }
            }
            (Shape::Text(first, i), Shape::Text(second, j)) if one.overlaps(&two) => {
                let (owner, text) = self.text(first, i);
                let (other, written) = self.text(second, j);
                let subjects = vec![text_subject(owner, text), text_subject(other, written)];
                self.found(Rule::TextOverText, subjects);
            }
            // A line through a node's text that is not its end is through
            // the node itself, which is the finding said; through a text of
            // the node it ends at, or of anything else, it is this one.
            (Shape::Text(owner, index), Shape::Piece(line, piece))
                if owner != Owner::Line(line)
                    && piece.enters(&one)
                    && self.ends_at_owner(owner, line) =>
            {
                let rule = if matches!(owner, Owner::Heading(_)) {
                    Rule::LineThroughHeading
                } else {
                    Rule::LineThroughText
                };
                let (by, text) = self.text(owner, index);
                let subjects = vec![
                    Subject::Element(self.drawing.lines()[line].id.clone()),
                    text_subject(by, text),
                ];
                self.found(rule, subjects);
            }
            // A text or a line over a cluster is a cluster's way: what
            // joins its members to the rest crosses its edge. (No other
            // pair comes in `rank`'s order.)
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Shape, near};
    use crate::geometry::{Length, Point, Rectangle};

    fn rectangles(placed: &[(i32, i32, i32, i32)]) -> Vec<(Rectangle, Shape)> {
        placed
            .iter()
            .enumerate()
            .map(|(index, (x, y, width, height))| {
                let rectangle = Rectangle::new(
                    Point::new(Length::steps(*x), Length::steps(*y)),
                    Length::steps(*width),
                    Length::steps(*height),
                );
                (rectangle, Shape::Node(index))
            })
            .collect()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DIAGRAM-21. Technique: differential, property. Oracle: reference.
        #[test]
        fn the_sweep_pairs_exactly_the_shapes_every_pair_compared_would(
            placed in proptest::collection::vec((0..2000_i32, 0..2000_i32, 0..300_i32, 0..300_i32), 0..40),
        ) {
            let shapes = rectangles(&placed);
            let swept: BTreeSet<(usize, usize)> = near(&shapes).into_iter().collect();
            let mut compared = BTreeSet::new();
            for first in 0..shapes.len() {
                for second in first + 1..shapes.len() {
                    let grown = |index: usize| shapes[index].0.inflated(super::RUN_DISTANCE);
                    if grown(first).meets(&grown(second)) {
                        compared.insert((first, second));
                    }
                }
            }
            prop_assert_eq!(swept, compared);
        }
    }
}
