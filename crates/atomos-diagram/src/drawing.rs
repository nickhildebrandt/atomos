// SPDX-License-Identifier: Apache-2.0

//! The drawing model: what a layout produces and the check and the writer
//! read -- nodes, clusters, lines and buses on the plane, each with the
//! stable id its caller's model gives it, the meanings the house style
//! colours, and the texts measured in their faces.
//!
//! A [`Drawing`] is the one place every element of a figure is held, in
//! the order its layout added them, which is the order the writer writes
//! them in: the same model gives the same bytes. It is laid out but not
//! yet judged; [`Drawing::check`] judges it and gives the [`Checked`]
//! drawing, which alone the writer takes ([`crate::svg`]), so no drawing
//! is written that the check has not passed.

use std::collections::BTreeSet;
use std::fmt;

use crate::check::{self, Checked, Refusal};
use crate::geometry::{Length, Point, Rectangle, Segment};
use crate::text::{Anchor, Role, Setting, Style, Text, Unmeasurable};

/// The margin the check leaves around everything drawn: 8 pixels.
pub const MARGIN: Length = Length::whole(8);

/// The space between a node's edge and its text, across: 10 pixels.
pub const PADDING_ACROSS: Length = Length::whole(10);

/// The space between a node's edge and its text, down: 6 pixels.
pub const PADDING_DOWN: Length = Length::whole(6);

/// An element's id: what its caller's model calls it, `machine-gw01`.
/// Lower-case ASCII letters, digits and hyphens, beginning with a letter,
/// no hyphen at its end and none doubled, at most 64 characters: a name
/// that is an XML id and a URL's fragment as it is, needs no escaping
/// anywhere, and joined to a figure's id by a hyphen stays one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElementId(String);

/// The longest an [`ElementId`] may be: 64 characters.
pub const LONGEST_ID: usize = 64;

impl ElementId {
    /// `id`, where it is one.
    ///
    /// # Errors
    ///
    /// [`NoId`] where `id` is empty, longer than [`LONGEST_ID`], begins
    /// with anything but a lower-case letter, holds anything but
    /// lower-case letters, digits and hyphens, or holds a hyphen at its end
    /// or two in a row.
    pub fn new(id: &str) -> Result<Self, NoId> {
        let refused = || NoId { id: id.to_owned() };
        let first = id.bytes().next().ok_or_else(refused)?;
        let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
        if id.len() > LONGEST_ID
            || !first.is_ascii_lowercase()
            || !id.bytes().all(allowed)
            || id.ends_with('-')
            || id.contains("--")
        {
            return Err(refused());
        }
        Ok(Self(id.to_owned()))
    }

    /// The id as written.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ElementId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A name that is no [`ElementId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{id:?} is no element's id: lower-case letters, digits and single hyphens, beginning with a \
     letter and ending with a letter or a digit, at most 64 characters"
)]
pub struct NoId {
    /// The name refused.
    pub id: String,
}

/// Where an element leads when it is followed: a section of the document
/// the figure stands in, by its fragment (`#machine-gw01`). Nothing else
/// can be written as a link -- no other page, no scheme -- so a figure
/// cannot lead out of its document, or run anything.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Link(ElementId);

impl Link {
    /// The link to the section whose id is `section`.
    #[must_use]
    pub const fn to(section: ElementId) -> Self {
        Self(section)
    }

    /// The section it leads to.
    #[must_use]
    pub const fn section(&self) -> &ElementId {
        &self.0
    }
}

/// A meaning the house style colours an element by, which the diagram in
/// words says too (WCAG 2.2, success criterion 1.4.1): the house classes
/// of Q-502 as decision 0314 amends it, the manual's classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Meaning {
    /// The subject of the figure.
    Accent,
    /// A check.
    Check,
    /// What succeeds.
    Good,
    /// What is refused.
    Refused,
    /// An atomos machine.
    Atomos,
    /// What is outside atomos.
    External,
    /// Stored data.
    Store,
    /// A step.
    Step,
    /// What is decided and not built yet: drawn dashed.
    Planned,
}

impl Meaning {
    /// Every meaning, in the order of the variants.
    pub const ALL: [Self; 9] = [
        Self::Accent,
        Self::Check,
        Self::Good,
        Self::Refused,
        Self::Atomos,
        Self::External,
        Self::Store,
        Self::Step,
        Self::Planned,
    ];

    /// The class it is written as.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Accent => "accent",
            Self::Check => "check",
            Self::Good => "good",
            Self::Refused => "refused",
            Self::Atomos => "atomos",
            Self::External => "external",
            Self::Store => "store",
            Self::Step => "step",
            Self::Planned => "planned",
        }
    }

    /// What the diagram in words says of it: the words the colour stands
    /// for, the manual's.
    #[must_use]
    pub const fn in_words(self) -> &'static str {
        match self {
            Self::Accent => "the subject",
            Self::Check => "a check",
            Self::Good => "succeeds",
            Self::Refused => "refused",
            Self::Atomos => "an atomos machine",
            Self::External => "outside atomos",
            Self::Store => "stored data",
            Self::Step => "a step",
            Self::Planned => "planned",
        }
    }
}

/// The lines of a node's label, measured: its title, and its detail below,
/// each centred on the block's middle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Block {
    texts: Vec<Text>,
    width: Length,
    height: Length,
}

impl Block {
    /// The block of `title` and the `details` below it, each with its
    /// setting.
    ///
    /// # Errors
    ///
    /// [`Unmeasurable`] where a line holds a character its face cannot
    /// draw.
    pub fn new(title: (&str, Setting), details: &[(&str, Setting)]) -> Result<Self, Unmeasurable> {
        let lines = std::iter::once((title.0, Style::new(Role::Title, title.1))).chain(
            details
                .iter()
                .map(|(content, setting)| (*content, Style::new(Role::Detail, *setting))),
        );
        let mut texts = Vec::new();
        let mut width = Length::ZERO;
        let mut height = Length::ZERO;
        for (content, style) in lines {
            // Laid out about the block's top middle; `set_in` moves them.
            let baseline = Point::new(Length::ZERO, height + style.ascent());
            let text = Text::new(content, style, Anchor::Middle, baseline)?;
            width = width.max(text.width());
            height = height + style.line_height();
            texts.push(text);
        }
        Ok(Self {
            texts,
            width,
            height,
        })
    }

    /// The smallest box that holds it with the house style's padding.
    #[must_use]
    pub fn size(&self) -> (Length, Length) {
        (
            self.width + PADDING_ACROSS.times(2),
            self.height + PADDING_DOWN.times(2),
        )
    }

    /// Its lines set in `rectangle`: centred across, and in the middle of
    /// its height.
    #[must_use]
    pub fn set_in(&self, rectangle: &Rectangle) -> Vec<Text> {
        let middle = rectangle.left() + rectangle.width().half();
        let top = rectangle.top() + (rectangle.height() - self.height).half();
        self.texts
            .iter()
            .map(|text| text.moved(middle, top))
            .collect()
    }
}

/// A node: a box with its title and detail.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Node {
    /// Its id.
    pub id: ElementId,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Its box.
    pub rectangle: Rectangle,
    /// Its texts: its title first, then its detail.
    pub texts: Vec<Text>,
    /// Where it leads.
    pub link: Option<Link>,
}

impl Node {
    /// The node `id` whose box is `rectangle`, with `block` set in it.
    #[must_use]
    pub fn new(id: ElementId, block: &Block, rectangle: Rectangle) -> Self {
        Self {
            id,
            meanings: BTreeSet::new(),
            texts: block.set_in(&rectangle),
            rectangle,
            link: None,
        }
    }

    /// The node `id` in the smallest box that holds `block`, its top left
    /// corner at `corner`.
    #[must_use]
    pub fn fitted(id: ElementId, block: &Block, corner: Point) -> Self {
        let (width, height) = block.size();
        Self::new(id, block, Rectangle::new(corner, width, height))
    }
}

/// A cluster: a box around the nodes and clusters that are its members,
/// with its heading.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cluster {
    /// Its id.
    pub id: ElementId,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Its box.
    pub rectangle: Rectangle,
    /// Its heading, within its box.
    pub heading: Text,
    /// The nodes and clusters within it, as its caller's model has them.
    pub members: Vec<ElementId>,
    /// Where it leads.
    pub link: Option<Link>,
}

/// What a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// An edge between elements, or from one into the open.
    Edge,
    /// A bus: a heavy line that other lines end on, a network.
    Bus,
}

impl Kind {
    /// The class it is written as.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Bus => "bus",
        }
    }
}

/// What a line's end is drawn with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Head {
    /// Nothing: the line simply ends.
    Plain,
    /// An arrowhead pointing out of the line.
    Arrow,
}

/// An end of a line: the element it meets, if any, and what it is drawn
/// with.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct End {
    /// The node, cluster or line it meets; `None` for an end in the open.
    pub element: Option<ElementId>,
    /// What it is drawn with.
    pub head: Head,
}

impl End {
    /// An end at `element`, drawn with `head`.
    #[must_use]
    pub const fn at(element: ElementId, head: Head) -> Self {
        Self {
            element: Some(element),
            head,
        }
    }

    /// An end in the open, meeting nothing.
    #[must_use]
    pub const fn open() -> Self {
        Self {
            element: None,
            head: Head::Plain,
        }
    }
}

/// A line: an edge or a bus, through its corners.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Line {
    /// Its id.
    pub id: ElementId,
    /// What it is.
    pub kind: Kind,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Its corners, from its start to its end: two at least.
    pub corners: Vec<Point>,
    /// How round its corners are drawn: nought for sharp ones.
    pub radius: Length,
    /// Its start.
    pub from: End,
    /// Its end.
    pub to: End,
    /// What it says beside it.
    pub labels: Vec<Text>,
    /// Whether it jumps the lines it crosses: drawn over them, with a gap
    /// of the background on either side of each crossing.
    pub jumps: bool,
    /// Where it leads.
    pub link: Option<Link>,
}

/// A corner of a line drawn round: from `start` on the way in, curving
/// towards `corner`, to `end` on the way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bend {
    /// Where the curve begins.
    pub start: Point,
    /// The corner it curves towards: the quadratic curve's control point.
    pub corner: Point,
    /// Where it ends.
    pub end: Point,
}

/// How many straight pieces a round corner is judged as: six.
const PIECES: i32 = 6;

impl Line {
    /// Its round corners, one for each corner but the first and the last,
    /// each as far round as its radius and half of each piece beside it
    /// allow; none where its radius is nought.
    #[must_use]
    pub fn bends(&self) -> Vec<Bend> {
        if self.radius <= Length::ZERO {
            return Vec::new();
        }
        self.corners
            .windows(3)
            .map(|three| {
                let (before, corner, after) = (three[0], three[1], three[2]);
                let inward = Segment::new(corner, before).length();
                let outward = Segment::new(corner, after).length();
                let radius = self.radius.in_pixels().min(inward / 2.0).min(outward / 2.0);
                let towards = |to: Point, length: f64| {
                    let fraction = if length == 0.0 { 0.0 } else { radius / length };
                    let (x, y) = Segment::new(corner, to).at(fraction);
                    Point::new(Length::pixels(x), Length::pixels(y))
                };
                Bend {
                    start: towards(before, inward),
                    corner,
                    end: towards(after, outward),
                }
            })
            .collect()
    }

    /// The line as the check judges it: its corners, each round one as
    /// six straight pieces along its curve, on the grid, and no
    /// point twice in a row.
    #[must_use]
    pub fn path(&self) -> Vec<Point> {
        let bends = self.bends();
        if bends.is_empty() {
            let mut path = self.corners.clone();
            path.dedup();
            return path;
        }
        let mut path = Vec::with_capacity(self.corners.len() + bends.len() * 6);
        path.extend(self.corners.first().copied());
        for bend in &bends {
            path.push(bend.start);
            for piece in 1..PIECES {
                let t = f64::from(piece) / f64::from(PIECES);
                let u = 1.0 - t;
                let along = |start: Length, corner: Length, end: Length| {
                    Length::pixels(
                        u * u * start.in_pixels()
                            + 2.0 * u * t * corner.in_pixels()
                            + t * t * end.in_pixels(),
                    )
                };
                path.push(Point::new(
                    along(bend.start.x, bend.corner.x, bend.end.x),
                    along(bend.start.y, bend.corner.y, bend.end.y),
                ));
            }
            path.push(bend.end);
        }
        path.extend(self.corners.last().copied());
        path.dedup();
        path
    }

    /// Its straight pieces as the check judges them.
    #[must_use]
    pub fn segments(&self) -> Vec<Segment> {
        self.path()
            .windows(2)
            .map(|two| Segment::new(two[0], two[1]))
            .collect()
    }

    /// The elements it meets at its ends.
    pub fn ends(&self) -> impl Iterator<Item = &ElementId> {
        self.from.element.iter().chain(self.to.element.iter())
    }
}

/// What the id of a figure's description is, after the figure's own and a
/// hyphen.
pub(crate) const DESCRIPTION: &str = "desc";

/// An element added under an id another element of the drawing has, or
/// under one its SVG would write as the id of the figure's description or
/// of its caption.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the drawing {figure} has {id} already, an element's, its description's or its caption's: \
     every element's id is its own"
)]
pub struct Duplicate {
    /// The drawing's figure.
    pub figure: ElementId,
    /// The id given twice.
    pub id: ElementId,
}

/// A figure as its layout laid it out, before the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawing {
    figure: ElementId,
    caption: ElementId,
    bound: Length,
    ids: BTreeSet<ElementId>,
    clusters: Vec<Cluster>,
    nodes: Vec<Node>,
    lines: Vec<Line>,
}

impl Drawing {
    /// An empty drawing of the figure `figure`, which the page's element
    /// `caption` names, to be at most `bound` wide.
    #[must_use]
    pub fn new(figure: ElementId, caption: ElementId, bound: Length) -> Self {
        Self {
            figure,
            caption,
            bound,
            ids: BTreeSet::new(),
            clusters: Vec::new(),
            nodes: Vec::new(),
            lines: Vec::new(),
        }
    }

    /// Its figure's id, which every id it writes begins with.
    #[must_use]
    pub const fn figure(&self) -> &ElementId {
        &self.figure
    }

    /// The id of the page's element that is its caption.
    #[must_use]
    pub const fn caption(&self) -> &ElementId {
        &self.caption
    }

    /// The width it may take at most.
    #[must_use]
    pub const fn bound(&self) -> Length {
        self.bound
    }

    /// Its clusters, in the order added.
    #[must_use]
    pub fn clusters(&self) -> &[Cluster] {
        &self.clusters
    }

    /// Its nodes, in the order added.
    #[must_use]
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// Its lines, in the order added.
    #[must_use]
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// Whether an element of it has the id `id`.
    #[must_use]
    pub fn has(&self, id: &ElementId) -> bool {
        self.ids.contains(id)
    }

    fn claim(&mut self, id: &ElementId) -> Result<(), Duplicate> {
        // Written as `<figure>-<id>`, as the description is as
        // `<figure>-desc` (crate::svg).
        let figure_s = |written: &str| {
            written
                .strip_prefix(self.figure.word())
                .and_then(|rest| rest.strip_prefix('-'))
                == Some(id.word())
        };
        if !figure_s(&format!("{}-{DESCRIPTION}", self.figure.word()))
            && !figure_s(self.caption.word())
            && self.ids.insert(id.clone())
        {
            Ok(())
        } else {
            Err(Duplicate {
                figure: self.figure.clone(),
                id: id.clone(),
            })
        }
    }

    /// `node` added.
    ///
    /// # Errors
    ///
    /// [`Duplicate`] where an element of the drawing has its id.
    pub fn add_node(&mut self, node: Node) -> Result<(), Duplicate> {
        self.claim(&node.id)?;
        self.nodes.push(node);
        Ok(())
    }

    /// `cluster` added.
    ///
    /// # Errors
    ///
    /// [`Duplicate`] where an element of the drawing has its id.
    pub fn add_cluster(&mut self, cluster: Cluster) -> Result<(), Duplicate> {
        self.claim(&cluster.id)?;
        self.clusters.push(cluster);
        Ok(())
    }

    /// `line` added.
    ///
    /// # Errors
    ///
    /// [`Duplicate`] where an element of the drawing has its id.
    pub fn add_line(&mut self, line: Line) -> Result<(), Duplicate> {
        self.claim(&line.id)?;
        self.lines.push(line);
        Ok(())
    }

    /// Everything it draws moved `dx` across and `dy` down.
    pub(crate) fn translate(&mut self, dx: Length, dy: Length) {
        for cluster in &mut self.clusters {
            cluster.rectangle = cluster.rectangle.moved(dx, dy);
            cluster.heading = cluster.heading.moved(dx, dy);
        }
        for node in &mut self.nodes {
            node.rectangle = node.rectangle.moved(dx, dy);
            for text in &mut node.texts {
                *text = text.moved(dx, dy);
            }
        }
        for line in &mut self.lines {
            for corner in &mut line.corners {
                *corner = corner.moved(dx, dy);
            }
            for label in &mut line.labels {
                *label = label.moved(dx, dy);
            }
        }
    }

    /// The smallest rectangle holding everything it draws; `None` for a
    /// drawing of nothing.
    #[must_use]
    pub fn extent(&self) -> Option<Rectangle> {
        let clusters = self
            .clusters
            .iter()
            .flat_map(|cluster| [cluster.rectangle, cluster.heading.line_box()]);
        let nodes = self.nodes.iter().flat_map(|node| {
            std::iter::once(node.rectangle).chain(node.texts.iter().map(Text::line_box))
        });
        let lines = self.lines.iter().flat_map(|line| {
            line.corners
                .iter()
                .map(|corner| Rectangle::new(*corner, Length::ZERO, Length::ZERO))
                .chain(line.labels.iter().map(Text::line_box))
        });
        clusters
            .chain(nodes)
            .chain(lines)
            .reduce(|all, one| all.union(&one))
    }

    /// The drawing judged by the geometric check: moved so that what it
    /// draws begins [`MARGIN`] from the top left, framed with that margin
    /// all round, and held to every rule of [`crate::check`].
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming every finding: each rule broken and the
    /// elements that break it.
    pub fn check(self) -> Result<Checked, Refusal> {
        check::judged(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        Block, Drawing, Duplicate, ElementId, End, Head, Kind, Line, Link, Meaning, NoId, Node,
        PADDING_ACROSS, PADDING_DOWN,
    };
    use crate::geometry::{Length, Point, Rectangle};
    use crate::text::{Setting, Text};

    fn id(id: &str) -> ElementId {
        ElementId::new(id).unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
    }

    fn point(x: i32, y: i32) -> Point {
        Point::new(Length::whole(x), Length::whole(y))
    }

    /// Verifies: REQ-DIAGRAM-18. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_id_is_lower_case_letters_digits_and_single_hyphens() {
        for good in ["a", "machine-gw01", "z9", &"a".repeat(64)] {
            assert_eq!(
                ElementId::new(good).map(|id| id.word().to_owned()),
                Ok(good.to_owned())
            );
        }
        for bad in [
            "",
            "9a",
            "-a",
            "a-",
            "a--b",
            "Machine",
            "a b",
            "a_b",
            "a\"b",
            "\u{e9}",
            &"a".repeat(65),
        ] {
            assert_eq!(
                ElementId::new(bad),
                Err(NoId { id: bad.to_owned() }),
                "{bad:?}"
            );
        }
        assert!(
            ElementId::new("A")
                .err()
                .is_some_and(|refusal| atomos_error::said(&refusal).contains("at most 64"))
        );
        assert_eq!(id("gw01").to_string(), "gw01");
        assert_eq!(Link::to(id("gw01")).section(), &id("gw01"));
    }

    /// Verifies: REQ-DIAGRAM-18. Technique: partition. Oracle: specification.
    #[test]
    fn every_meaning_has_its_class_and_its_words() {
        let words: BTreeSet<&str> = Meaning::ALL.iter().map(|meaning| meaning.word()).collect();
        assert_eq!(
            words,
            BTreeSet::from([
                "accent", "atomos", "check", "external", "good", "planned", "refused", "step",
                "store"
            ])
        );
        assert_eq!(Meaning::Atomos.in_words(), "an atomos machine");
        let said: BTreeSet<&str> = Meaning::ALL
            .iter()
            .map(|meaning| meaning.in_words())
            .collect();
        assert_eq!(said.len(), Meaning::ALL.len());
        assert_eq!((Kind::Edge.word(), Kind::Bus.word()), ("edge", "bus"));
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_block_s_box_holds_its_widest_line_and_every_line_s_height_with_padding() {
        let block = Block::new(
            ("gw01", Setting::Code),
            &[("Router (standby, VRRP)", Setting::Prose)],
        )
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        let node = Node::fitted(id("machine-gw01"), &block, point(10, 20));
        let (width, height) = block.size();
        assert_eq!(node.rectangle, Rectangle::new(point(10, 20), width, height));
        let widest = node
            .texts
            .iter()
            .map(Text::width)
            .max()
            .unwrap_or(Length::ZERO);
        assert_eq!(width, widest + PADDING_ACROSS.times(2));
        let lines = node
            .texts
            .iter()
            .map(|text| text.style().line_height())
            .fold(Length::ZERO, |sum, one| sum + one);
        assert_eq!(height, lines + PADDING_DOWN.times(2));
        for text in &node.texts {
            assert!(node.rectangle.contains(&text.line_box()), "{text}");
        }
        assert_eq!(node.texts.len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-18. Technique: partition. Oracle: specification.
    #[test]
    fn an_id_is_given_to_one_element_alone() {
        let mut drawing = Drawing::new(id("figure"), id("figure-caption"), Length::whole(100));
        let block = Block::new(("a", Setting::Prose), &[])
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(
            drawing.add_node(Node::fitted(id("a"), &block, point(0, 0))),
            Ok(())
        );
        let line = Line {
            id: id("a"),
            kind: Kind::Edge,
            meanings: BTreeSet::new(),
            corners: vec![point(0, 0), point(10, 0)],
            radius: Length::ZERO,
            from: End::open(),
            to: End::at(id("a"), Head::Arrow),
            labels: Vec::new(),
            jumps: false,
            link: None,
        };
        assert_eq!(
            drawing.add_line(line),
            Err(Duplicate {
                figure: id("figure"),
                id: id("a")
            })
        );
        assert!(drawing.has(&id("a")) && !drawing.has(&id("b")));
        assert_eq!(drawing.lines().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-18. Technique: boundary. Oracle: specification.
    #[test]
    fn a_round_corner_stays_within_half_of_each_piece_beside_it() {
        let line = Line {
            id: id("l"),
            kind: Kind::Edge,
            meanings: BTreeSet::new(),
            corners: vec![point(0, 0), point(10, 0), point(10, 100)],
            radius: Length::whole(20),
            from: End::open(),
            to: End::open(),
            labels: Vec::new(),
            jumps: false,
            link: None,
        };
        let bends = line.bends();
        assert_eq!(bends.len(), 1);
        // Half of the first piece, 5 px, bounds the radius of 20.
        assert_eq!(bends[0].start, point(5, 0));
        assert_eq!(bends[0].end, point(10, 5));
        let path = line.path();
        assert_eq!(path.first(), Some(&point(0, 0)));
        assert_eq!(path.last(), Some(&point(10, 100)));
        assert_eq!(path.len(), 2 + 2 + 5);
        let sharp = Line {
            radius: Length::ZERO,
            ..line.clone()
        };
        assert_eq!(sharp.path(), sharp.corners);
        assert_eq!(sharp.segments().len(), 2);
        assert_eq!(line.ends().count(), 0);
    }
}
