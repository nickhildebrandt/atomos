// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The layered layout: a directed graph drawn in ranks, each edge pointing
//! from the rank of what it leaves to the rank of what it enters -- down,
//! or in the [`Direction`] the figure asks for -- the way zones and their
//! conduits, services and what they depend on, backups, updates and
//! decision trees are drawn (decision 0314 section 7).
//!
//! The layout is dagre's, adopted from its Rust port (decision 0439; the
//! crate's `ATTRIBUTION.md`): every cycle broken where atomos finds cycles,
//! by `atomos-graph` (decision 0159), the edge into the first node of each
//! turned round and drawn in its own direction again at the end; ranks by
//! the network simplex, so that edges are as short as they can be; the
//! order within each rank by barycentres, swept down and up until the
//! crossings stop falling; and the coordinates by Brandes and Koepf's four
//! alignments, balanced. A long edge runs through a slot of its own in every
//! rank it crosses, and an edge's label takes a slot of its own beside it,
//! so that no node, edge or label is placed over another.
//!
//! An edge is drawn through its slot in each rank it crosses, as dagre
//! gives it, with three rules of atomos's own (down being the figure's
//! direction, across its ranks, whichever way they run):
//!
//! - **Passages.** In the band of a rank, from the top of its tallest box
//!   to the bottom, an edge runs straight down through its slot, and it
//!   slants only in the gaps between bands, where nothing but edges lies.
//!   So no edge can pass through a node or a label not its own: in a band,
//!   every box and every slot has its own width, and the gaps hold none.
//! - **Ports.** An edge leaves and enters its nodes straight down, at a
//!   port of its own: the edges on one side of a node are taken in the
//!   order of where they head, each set where it heads but at least the
//!   edge separation past the one before, kept off the corners. A node is
//!   made broad enough for that, its box wider than its text where its
//!   edges need it: the edge separation for each end past the first, and
//!   the inset at either corner.
//! - **Slants.** A gap is made deeper where an edge would slant across it
//!   more than twice as far as it falls, so that two edges side by side
//!   stay apart. Two edges may still run together where they cross at a
//!   narrow angle in one gap, or run side by side there; routing them in
//!   channels of their own is part 4 of roadmap M14.52.
//!
//! [`lay_out`] takes the figure's nodes and edges in its caller's order --
//! the order the layout breaks its ties in, so that the same figure is
//! laid out the same way every time and renaming its nodes in the same
//! order changes nothing -- and gives the [`Drawing`] its caller checks
//! and writes. Every text is measured from the face it is drawn in
//! ([`crate::text`]), and every coordinate is put on the drawing's grid of
//! a tenth of a pixel once, at the end.
//!
//! ```
//! use atomos_diagram::drawing::{Block, ElementId};
//! use atomos_diagram::geometry::Length;
//! use atomos_diagram::layered::{self, Edge, Node};
//! use atomos_diagram::text::Setting;
//!
//! let id = |id: &str| ElementId::new(id).expect("an id");
//! let node = |name: &str| {
//!     let block = Block::new((name, Setting::Code), &[]).expect("measured");
//!     Node::new(id(name), block)
//! };
//! let nodes = [node("internet"), node("dmz"), node("servers")];
//! let edges = [
//!     Edge::new(id("inbound"), id("internet"), id("dmz")),
//!     Edge::new(id("proxied"), id("dmz"), id("servers")),
//! ];
//! let figure = layered::Figure::new(id("zones"), id("zones-caption"), Length::whole(1100));
//! let drawing = layered::lay_out(&figure, &nodes, &edges).expect("laid out");
//! let checked = drawing.check().expect("no rule broken");
//! assert!(atomos_diagram::svg::write(&checked).contains("zones-internet"));
//! ```

mod acyclic;
mod border_segments;
mod coordinate_system;
mod graph;
mod intersect;
mod labels;
mod nesting;
mod normalise;
mod order;
mod parent_dummy_chains;
mod pipeline;
mod position;
mod rank;
mod util;

use std::collections::{BTreeMap, BTreeSet};

use self::graph::GraphOptions;
use self::labels::{EdgeLabel, LayoutGraph, LayoutOptions, NodeLabel, RankDir};
use crate::drawing::{self, Block, Drawing, ElementId, End, Head, Kind, Line, Link, Meaning};
use crate::geometry::{Length, Point, Rectangle};
use crate::text::{Role, Setting, Style, Text, Unmeasurable};

/// The space between two nodes side by side in a rank: 24 pixels.
pub const NODE_SEPARATION: Length = Length::whole(24);

/// The space between two edges side by side, or an edge and a node, in a
/// rank: 12 pixels, four times the 3 pixels within which the check holds
/// two lines to run together.
pub const EDGE_SEPARATION: Length = Length::whole(12);

/// The space between two ranks: 36 pixels, room for an arrowhead and the
/// slant of the edges between them.
pub const RANK_SEPARATION: Length = Length::whole(36);

/// The space between an edge and its label: 6 pixels.
pub const LABEL_OFFSET: Length = Length::whole(6);

/// The way a layered figure's ranks follow one another, each edge pointing
/// that way but where it closes a cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Direction {
    /// From the top down: the first rank at the top.
    #[default]
    Down,
    /// From the left to the right.
    Right,
    /// From the bottom up.
    Up,
    /// From the right to the left.
    Left,
}

impl Direction {
    /// Whether the ranks run across the page, each a column.
    const fn sideways(self) -> bool {
        matches!(self, Self::Right | Self::Left)
    }

    /// dagre's name for it.
    const fn rankdir(self) -> RankDir {
        match self {
            Self::Down => RankDir::TB,
            Self::Right => RankDir::LR,
            Self::Up => RankDir::BT,
            Self::Left => RankDir::RL,
        }
    }
}

/// A layered figure: its id, its caption's, the width it is held to, and
/// the way its ranks run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figure {
    /// Its id.
    pub id: ElementId,
    /// Its caption's id.
    pub caption: ElementId,
    /// The width its drawing may take.
    pub bound: Length,
    /// The way its ranks run.
    pub direction: Direction,
}

impl Figure {
    /// The figure `id`, captioned `caption`, held to `bound`, its ranks
    /// running down.
    #[must_use]
    pub fn new(id: ElementId, caption: ElementId, bound: Length) -> Self {
        Self {
            id,
            caption,
            bound,
            direction: Direction::Down,
        }
    }
}

/// A node of a layered figure: what its box says, and what it means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Its id.
    pub id: ElementId,
    /// Its title and detail, measured.
    pub block: Block,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Where it leads.
    pub link: Option<Link>,
}

impl Node {
    /// The node `id` saying `block`, with no meaning and no link.
    #[must_use]
    pub fn new(id: ElementId, block: Block) -> Self {
        Self {
            id,
            block,
            meanings: BTreeSet::new(),
            link: None,
        }
    }
}

/// How far an edge is kept off a node's corner where it meets its side, at
/// most -- a quarter of the side, where that is less: 12 pixels, so that
/// an arrowhead lies on the side whole.
pub const INSET: Length = Length::whole(12);

/// An edge's label: what it says, and how it is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// What it says.
    pub content: String,
    /// How it is set: prose, or code such as a port.
    pub setting: Setting,
}

/// An edge of a layered figure: from a node to a node, drawn with an
/// arrowhead where it enters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    /// Its id.
    pub id: ElementId,
    /// The node it leaves.
    pub from: ElementId,
    /// The node it enters.
    pub to: ElementId,
    /// What it says beside it.
    pub label: Option<Label>,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Where it leads.
    pub link: Option<Link>,
}

impl Edge {
    /// The edge `id` from `from` to `to`, with no label, no meaning and no
    /// link.
    #[must_use]
    pub fn new(id: ElementId, from: ElementId, to: ElementId) -> Self {
        Self {
            id,
            from,
            to,
            label: None,
            meanings: BTreeSet::new(),
            link: None,
        }
    }
}

/// Why a layered figure cannot be laid out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An edge names a node the figure does not have.
    #[error("the edge {edge} names {end}, which is no node of the figure")]
    Unknown {
        /// The edge.
        edge: ElementId,
        /// The node it names.
        end: ElementId,
    },

    /// Two elements of the figure share an id.
    #[error("the figure's elements share an id")]
    Duplicate(#[source] drawing::Duplicate),

    /// An edge's label holds a character its face cannot draw.
    #[error("the label of the edge {edge} cannot be measured")]
    Unmeasurable {
        /// The edge.
        edge: ElementId,
        /// Why.
        #[source]
        why: Unmeasurable,
    },
}

/// The layered drawing of `figure` of `nodes` and `edges` in their order,
/// which breaks the layout's ties.
///
/// # Errors
///
/// [`Error::Unknown`] for the first edge, in the order given, that names a
/// node `nodes` does not hold; [`Error::Unmeasurable`] for the first label
/// a face cannot draw; [`Error::Duplicate`] for an id given twice.
pub fn lay_out(figure: &Figure, nodes: &[Node], edges: &[Edge]) -> Result<Drawing, Error> {
    let known: BTreeSet<&ElementId> = nodes.iter().map(|node| &node.id).collect();
    for edge in edges {
        for end in [&edge.from, &edge.to] {
            if !known.contains(end) {
                return Err(Error::Unknown {
                    edge: edge.id.clone(),
                    end: end.clone(),
                });
            }
        }
    }
    let labels = edges
        .iter()
        .map(|edge| measured(edge).map(|label| (edge.id.clone(), label)))
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let graph = laid_out(figure.direction, nodes, edges, &labels);

    let frame = Frame::of(figure.direction, &graph, edges);
    let mut drawing = Drawing::new(figure.id.clone(), figure.caption.clone(), figure.bound);
    for node in nodes {
        // Every node of the figure was set in the graph and keeps its label
        // through the layout, which gives it its place.
        let placed = graph.node(node.id.word()).cloned().unwrap_or_default();
        let (x, y) = frame.placed((placed.x.unwrap_or_default(), placed.y.unwrap_or_default()));
        // The corner rounded to the grid from the box's own edges, as the
        // edges' ends on them are, so that both meet on the same step.
        let corner = Point::new(
            Length::pixels(x - placed.width / 2.0),
            Length::pixels(y - placed.height / 2.0),
        );
        let mut drawn = drawing::Node::new(
            node.id.clone(),
            &node.block,
            Rectangle::new(
                corner,
                Length::pixels(placed.width),
                Length::pixels(placed.height),
            ),
        );
        drawn.meanings.clone_from(&node.meanings);
        drawn.link.clone_from(&node.link);
        drawing.add_node(drawn).map_err(Error::Duplicate)?;
    }
    for (index, edge) in edges.iter().enumerate() {
        let label = labels.get(&edge.id).and_then(Option::as_ref);
        drawing
            .add_line(line(&frame, index, &graph, edge, label))
            .map_err(Error::Duplicate)?;
    }
    Ok(drawing)
}

/// The layout graph of `nodes` and `edges`, their labels measured as
/// `labels`, laid out with the house's separations, its ranks running
/// `direction`.
fn laid_out(
    direction: Direction,
    nodes: &[Node],
    edges: &[Edge],
    labels: &BTreeMap<ElementId, Option<Text>>,
) -> LayoutGraph {
    let mut graph = LayoutGraph::with_options(GraphOptions {
        directed: true,
        multigraph: true,
        compound: true,
    });
    let mut ends: BTreeMap<&ElementId, usize> = BTreeMap::new();
    for edge in edges.iter().filter(|edge| edge.from != edge.to) {
        for end in [&edge.from, &edge.to] {
            *ends.entry(end).or_default() += 1;
        }
    }
    for node in nodes {
        let (width, height) = node.block.size();
        let (mut width, mut height) = (width.in_pixels(), height.in_pixels());
        let breadth = breadth_for(ends.get(&node.id).copied().unwrap_or_default());
        if direction.sideways() {
            height = height.max(breadth);
        } else {
            width = width.max(breadth);
        }
        graph.set_node(
            node.id.word(),
            Some(NodeLabel {
                width,
                height,
                ..NodeLabel::default()
            }),
        );
    }
    for edge in edges {
        let mut label = EdgeLabel {
            label_offset: LABEL_OFFSET.in_pixels(),
            ..EdgeLabel::default()
        };
        if let Some(text) = labels.get(&edge.id).and_then(Option::as_ref) {
            label.width = text.width().in_pixels();
            label.height = text.style().line_height().in_pixels();
        }
        graph.set_edge(
            edge.from.word(),
            edge.to.word(),
            Some(label),
            Some(edge.id.word()),
        );
    }
    pipeline::layout(
        &mut graph,
        Some(LayoutOptions {
            rankdir: direction.rankdir(),
            nodesep: NODE_SEPARATION.in_pixels(),
            edgesep: EDGE_SEPARATION.in_pixels(),
            ranksep: RANK_SEPARATION.in_pixels(),
            ..LayoutOptions::default()
        }),
    );
    graph
}

/// The breadth, across the ranks, a node needs for `ends` ends of edges
/// other than self-loops, all on one side at the worst: each port the edge
/// separation from the next, and the outer two the inset off the corners;
/// nought for a node of one end or none, which any box holds.
fn breadth_for(ends: usize) -> f64 {
    let gaps = u32::try_from(ends.saturating_sub(1)).unwrap_or(u32::MAX);
    if gaps == 0 {
        0.0
    } else {
        f64::from(gaps) * EDGE_SEPARATION.in_pixels() + 2.0 * INSET.in_pixels()
    }
}

/// The line of `edge`, the one at `index` in the figure's order, through
/// its passages in `frame`, laid out in `graph`, its label `label`
/// measured.
fn line(
    frame: &Frame,
    index: usize,
    graph: &LayoutGraph,
    edge: &Edge,
    label: Option<&Text>,
) -> Line {
    // Every edge was set under its own id, and the layout gives it back in
    // its own direction with its label's place.
    let placed = graph
        .edge(edge.from.word(), edge.to.word(), Some(edge.id.word()))
        .cloned()
        .unwrap_or_default();
    let mut corners: Vec<Point> = frame
        .passages(index)
        .into_iter()
        .map(|(x, y)| Point::new(Length::pixels(x), Length::pixels(y)))
        .collect();
    corners.dedup();
    let label = label.map(|text| {
        let (x, y) = frame.placed((placed.x.unwrap_or_default(), placed.y.unwrap_or_default()));
        text.moved(
            Length::pixels(x) - text.width().half(),
            Length::pixels(y) - text.style().line_height().half(),
        )
    });
    Line {
        id: edge.id.clone(),
        kind: Kind::Edge,
        meanings: edge.meanings.clone(),
        corners,
        radius: Length::ZERO,
        from: End::at(edge.from.clone(), Head::Plain),
        to: End::at(edge.to.clone(), Head::Arrow),
        labels: label.into_iter().collect(),
        jumps: false,
        link: edge.link.clone(),
    }
}

/// A box's middle and half its size, turned as [`Frame::turned`] turns
/// a point.
fn turned_box(sideways: bool, centre: (f64, f64), size: (f64, f64)) -> ((f64, f64), (f64, f64)) {
    (
        Frame::turned(sideways, centre),
        Frame::turned(sideways, (size.0 / 2.0, size.1 / 2.0)),
    )
}

/// A node as the passages see it, its ranks running down.
#[derive(Debug, Clone, Copy, Default)]
struct Seen {
    /// Its middle, across the ranks.
    middle: f64,
    /// Its middle, down the ranks.
    depth: f64,
    /// Half its depth.
    half: f64,
    /// How far from its middle an edge may meet its side: kept off its
    /// corners by a quarter of its breadth, at most the inset, so that an
    /// arrowhead lies on its side whole.
    reach: f64,
}

impl Seen {
    /// The node `id` of `graph` seen with its ranks running down, turned
    /// where `sideways`.
    fn of(graph: &LayoutGraph, sideways: bool, id: &ElementId) -> Self {
        graph.node(id.word()).map_or_else(Self::default, |node| {
            let ((middle, depth), (half_breadth, half)) = turned_box(
                sideways,
                (node.x.unwrap_or_default(), node.y.unwrap_or_default()),
                (node.width, node.height),
            );
            Self {
                middle,
                depth,
                half,
                reach: half_breadth - (half_breadth / 2.0).min(INSET.in_pixels()),
            }
        })
    }
}

/// An edge as the passages see it: dagre's points turned, and the nodes it
/// leaves and enters, or none for a self-loop, which keeps its points.
#[derive(Debug)]
struct Route {
    /// dagre's points, turned.
    points: Vec<(f64, f64)>,
    /// The node it leaves and the node it enters.
    ends: Option<(Seen, Seen)>,
}

impl Route {
    /// Down where the edge's end lies below its start, up where it was
    /// turned round to break a cycle.
    fn down(from: Seen, to: Seen) -> f64 {
        if to.depth >= from.depth { 1.0 } else { -1.0 }
    }
}

/// The side of a node an edge meets: the node's id, and whether it is the
/// side below.
type Side = (String, bool);

/// An edge's end on a side of a node: where it heads across, the edge's
/// place in the figure's order, and whether it is the end the edge enters.
type Heading = (f64, usize, bool);

/// The ranks' bands of a laid-out graph, seen with its ranks running down
/// -- each rank's middle, by the tenths of a pixel it lies at, and half the
/// depth of its deepest box, a node or an edge's label in its slot -- each
/// edge's corners, and the gaps deepened for its slants.
#[derive(Debug)]
struct Frame {
    /// Whether the ranks run across the page, so that a point's axes are
    /// swapped to see them run down.
    sideways: bool,
    /// Each band's middle, in steps, and half its depth.
    bands: BTreeMap<i32, f64>,
    /// Each edge's corners, in the figure's order, turned, before the gaps
    /// are deepened.
    corners: Vec<Vec<(f64, f64)>>,
    /// The gaps between bands deepened so that no edge slants across them
    /// more than [`SLANT`] times as far as it falls: each by where it
    /// begins, in steps, and how much deeper it is made.
    deepened: BTreeMap<i32, f64>,
}

/// How far across an edge may slant between two bands for each pixel it
/// falls: two, so that two edges side by side the edge separation apart
/// (12 pixels across) stay 12/√5, about 5.4 pixels, apart, more than the
/// check's run distance of 3.
const SLANT: f64 = 2.0;

impl Frame {
    /// The frame of `edges` in `graph`, laid out with its ranks running
    /// `direction`.
    fn of(direction: Direction, graph: &LayoutGraph, edges: &[Edge]) -> Self {
        let sideways = direction.sideways();
        let nodes = graph.nodes().into_iter().filter_map(|v| {
            graph.node(&v).and_then(|node| {
                node.x
                    .zip(node.y)
                    .map(|centre| turned_box(sideways, centre, (node.width, node.height)))
            })
        });
        let labels = graph.edges().into_iter().filter_map(|edge| {
            graph.edge_by_obj(&edge).and_then(|label| {
                label
                    .x
                    .zip(label.y)
                    .map(|centre| turned_box(sideways, centre, (label.width, label.height)))
            })
        });
        let mut bands = BTreeMap::new();
        for ((_, depth), (_, half)) in nodes.chain(labels) {
            let band: &mut f64 = bands.entry(Length::pixels(depth).in_steps()).or_default();
            *band = band.max(half);
        }
        let routes: Vec<Route> = edges
            .iter()
            .map(|edge| {
                // Every edge was set under its own id, and the layout gives
                // it back in its own direction with its points.
                let points = graph
                    .edge(edge.from.word(), edge.to.word(), Some(edge.id.word()))
                    .map_or_else(Vec::new, |label| {
                        label
                            .points
                            .iter()
                            .map(|point| Self::turned(sideways, (point.x, point.y)))
                            .collect()
                    });
                let ends = (edge.from != edge.to).then(|| {
                    (
                        Seen::of(graph, sideways, &edge.from),
                        Seen::of(graph, sideways, &edge.to),
                    )
                });
                Route { points, ends }
            })
            .collect();
        let ports = Self::ports(edges, &routes);
        let mut frame = Self {
            sideways,
            bands,
            corners: Vec::new(),
            deepened: BTreeMap::new(),
        };
        frame.corners = routes
            .iter()
            .enumerate()
            .map(|(index, route)| frame.route(&ports, index, route))
            .collect();
        for (route, corners) in routes.iter().zip(&frame.corners) {
            if route.ends.is_none() {
                continue;
            }
            for pair in corners.windows(2) {
                let [(top_across, top), (bottom_across, bottom)] = [pair[0], pair[1]];
                let (fall, slant) = ((bottom - top).abs(), (bottom_across - top_across).abs());
                if slant > SLANT * fall {
                    let gap = frame
                        .deepened
                        .entry(Length::pixels(top.min(bottom)).in_steps())
                        .or_default();
                    *gap = gap.max(slant / SLANT - fall);
                }
            }
        }
        frame
    }

    /// `point`, laid out by dagre, where the drawing has it: below every
    /// gap deepened above it.
    fn placed(&self, point: (f64, f64)) -> (f64, f64) {
        let (across, depth) = Self::turned(self.sideways, point);
        let below: f64 = self
            .deepened
            .range(..Length::pixels(depth).in_steps())
            .map(|(_, deeper)| deeper)
            .sum();
        Self::turned(self.sideways, (across, depth + below))
    }

    /// Where across its node each end of an edge meets it. The ends on one
    /// side of a node are taken in the order of where they head -- the
    /// slot or node they run to next, then the figure's order -- and each
    /// set where it heads, but at least the edge separation past the one
    /// before, all within the side's reach, closer only where the side is
    /// too short for them: so that two edges leave or enter a node apart.
    fn ports(edges: &[Edge], routes: &[Route]) -> BTreeMap<(usize, bool), f64> {
        let mut sides: BTreeMap<Side, (Seen, Vec<Heading>)> = BTreeMap::new();
        for (index, (edge, route)) in edges.iter().zip(routes).enumerate() {
            let points = route.points.as_slice();
            let (Some((from, to)), [_, second, ..], [.., penultimate, _]) =
                (route.ends, points, points)
            else {
                continue;
            };
            let below = Route::down(from, to) > 0.0;
            sides
                .entry((edge.from.word().to_owned(), below))
                .or_insert_with(|| (from, Vec::new()))
                .1
                .push((second.0, index, false));
            sides
                .entry((edge.to.word().to_owned(), !below))
                .or_insert_with(|| (to, Vec::new()))
                .1
                .push((penultimate.0, index, true));
        }
        let mut ports = BTreeMap::new();
        for (seen, mut ends) in sides.into_values() {
            ends.sort_by(|one, two| one.0.total_cmp(&two.0).then(one.1.cmp(&two.1)));
            let (low, high) = (seen.middle - seen.reach, seen.middle + seen.reach);
            let gaps = u32::try_from(ends.len().saturating_sub(1).max(1)).unwrap_or(u32::MAX);
            let spacing = EDGE_SEPARATION
                .in_pixels()
                .min((high - low) / f64::from(gaps));
            let mut placed: Vec<f64> = Vec::with_capacity(ends.len());
            for &(heading, _, _) in &ends {
                let floor = placed.last().map_or(low, |before| before + spacing);
                placed.push(heading.max(floor));
            }
            let mut ceiling = high;
            for place in placed.iter_mut().rev() {
                *place = place.min(ceiling);
                ceiling = *place - spacing;
            }
            for ((_, index, entered), place) in ends.into_iter().zip(placed) {
                ports.insert((index, entered), place);
            }
        }
        ports
    }

    /// `point` seen with the ranks running down, or back: its axes swapped
    /// where they run across.
    const fn turned(sideways: bool, (x, y): (f64, f64)) -> (f64, f64) {
        if sideways { (y, x) } else { (x, y) }
    }

    /// Half the depth of the band whose middle is `depth`: nought for a
    /// rank of slots alone.
    fn half(&self, depth: f64) -> f64 {
        self.bands
            .get(&Length::pixels(depth).in_steps())
            .copied()
            .unwrap_or_default()
    }

    /// The corners of the edge at `index` in the figure's order, in
    /// passages: from its port on the node it leaves straight to the edge
    /// of that node's band, through each slot straight down its band, and
    /// from the edge of the band of the node it enters straight to its
    /// port there -- the edge slanting only between bands. A self-loop
    /// keeps dagre's points, which lie beside its node.
    fn passages(&self, index: usize) -> Vec<(f64, f64)> {
        self.corners.get(index).map_or_else(Vec::new, |corners| {
            corners
                .iter()
                .map(|&point| self.placed(Self::turned(self.sideways, point)))
                .collect()
        })
    }

    /// The corners of `route`, the edge at `index`, its ranks running
    /// down, through its `ports`, before the gaps are deepened.
    fn route(
        &self,
        ports: &BTreeMap<(usize, bool), f64>,
        index: usize,
        route: &Route,
    ) -> Vec<(f64, f64)> {
        let (Some((from, to)), [_, inner @ .., _]) = (route.ends, route.points.as_slice()) else {
            return route.points.clone();
        };
        let port = |entered: bool, seen: &Seen| {
            ports.get(&(index, entered)).copied().unwrap_or(seen.middle)
        };
        let (from_across, to_across) = (port(false, &from), port(true, &to));
        let down = Route::down(from, to);
        let mut corners = vec![
            (from_across, from.depth + down * from.half),
            (from_across, from.depth + down * self.half(from.depth)),
        ];
        for &(across, depth) in inner {
            let half = self.half(depth);
            corners.push((across, depth - down * half));
            corners.push((across, depth + down * half));
        }
        corners.push((to_across, to.depth - down * self.half(to.depth)));
        corners.push((to_across, to.depth - down * to.half));
        corners
    }
}

/// `edge`'s label measured, its line box's corner at the origin, or none
/// where it has no label.
fn measured(edge: &Edge) -> Result<Option<Text>, Error> {
    edge.label
        .as_ref()
        .map(|label| {
            Text::at_corner(
                &label.content,
                Style::new(Role::Label, label.setting),
                Point::new(Length::ZERO, Length::ZERO),
            )
            .map_err(|why| Error::Unmeasurable {
                edge: edge.id.clone(),
                why,
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    /// The layout held to dagre.js's own: the thirty reference layouts
    /// dagre-rs's maintainer made by running dagre.js at commit 4713b59
    /// (`cross-validate/reference_data.json`, kept as this crate's fixture),
    /// each graph built as dagre-rs's cross-validation builds it, in the same
    /// order, and every node's place and rank, every edge's points and the
    /// graph's size compared within a pixel.
    mod reference {
        use atomos_json::Value;

        use crate::layered::graph::GraphOptions;
        use crate::layered::labels::{
            EdgeLabel, GraphLabel, LabelPos, LayoutGraph, LayoutOptions, NodeLabel, RankDir,
        };
        use crate::layered::pipeline;

        /// How far a coordinate may lie from dagre.js's: one pixel, as
        /// dagre-rs's cross-validation allows (dagre.js computes in the
        /// same doubles; the slack is for the order of a sum).
        const SLACK: f64 = 1.0;

        /// An edge of a reference graph: its ends, its name, and its label.
        struct Spec {
            v: &'static str,
            w: &'static str,
            name: Option<&'static str>,
            label: EdgeLabel,
        }

        /// The plain edge from `v` to `w`.
        fn plain(v: &'static str, w: &'static str) -> Spec {
            Spec {
                v,
                w,
                name: None,
                label: EdgeLabel::default(),
            }
        }

        /// A reference graph: its nodes in the order dagre.js was given
        /// them, the clusters among them, each child with its parent, and
        /// its edges.
        type Case = (
            &'static [&'static str],
            &'static [&'static str],
            &'static [(&'static str, &'static str)],
            Vec<Spec>,
        );

        /// The reference graph `case`: dagre-rs's `tests/cross_validate.rs`,
        /// case by case.
        #[expect(
            clippy::too_many_lines,
            reason = "the thirty reference graphs, one arm each, read best as one table"
        )]
        fn graph(case: &str) -> Case {
            match case {
                "single_node" => (&["a"], &[], &[], vec![]),
                "two_nodes" | "lr_direction" | "bt_direction" | "rl_direction" | "margins" => {
                    (&["a", "b"], &[], &[], vec![plain("a", "b")])
                }
                "diamond" => (
                    &["a", "b", "c", "d"],
                    &[],
                    &[],
                    vec![
                        plain("a", "b"),
                        plain("a", "c"),
                        plain("b", "d"),
                        plain("c", "d"),
                    ],
                ),
                "chain_5" => (
                    &["a", "b", "c", "d", "e"],
                    &[],
                    &[],
                    vec![
                        plain("a", "b"),
                        plain("b", "c"),
                        plain("c", "d"),
                        plain("d", "e"),
                    ],
                ),
                "edge_label" => (
                    &["a", "b"],
                    &[],
                    &[],
                    vec![Spec {
                        label: EdgeLabel {
                            width: 80.0,
                            height: 20.0,
                            labelpos: LabelPos::Centre,
                            ..EdgeLabel::default()
                        },
                        ..plain("a", "b")
                    }],
                ),
                "cycle" => (
                    &["a", "b", "c"],
                    &[],
                    &[],
                    vec![plain("a", "b"), plain("b", "c"), plain("c", "a")],
                ),
                "disconnected" => (
                    &["a", "b", "c", "d"],
                    &[],
                    &[],
                    vec![plain("a", "b"), plain("c", "d")],
                ),
                "custom_sep" => (
                    &["a", "b", "c"],
                    &[],
                    &[],
                    vec![plain("a", "b"), plain("a", "c")],
                ),
                "self_loop" => (
                    &["a", "b"],
                    &[],
                    &[],
                    vec![
                        plain("a", "b"),
                        Spec {
                            label: EdgeLabel {
                                width: 40.0,
                                height: 20.0,
                                ..EdgeLabel::default()
                            },
                            ..plain("a", "a")
                        },
                    ],
                ),
                "long_edge" => (
                    &["a", "b", "c"],
                    &[],
                    &[],
                    vec![plain("a", "b"), plain("a", "c"), plain("b", "c")],
                ),
                "fan_out" => (
                    &["root", "n0", "n1", "n2", "n3", "n4"],
                    &[],
                    &[],
                    ["n0", "n1", "n2", "n3", "n4"]
                        .into_iter()
                        .map(|w| plain("root", w))
                        .collect(),
                ),
                "varied_sizes" => (
                    &["small", "medium", "large"],
                    &[],
                    &[],
                    vec![
                        plain("small", "medium"),
                        plain("small", "large"),
                        plain("medium", "large"),
                    ],
                ),
                "parallel_edges" => (
                    &["a", "b"],
                    &[],
                    &[],
                    vec![
                        Spec {
                            name: Some("edge1"),
                            ..plain("a", "b")
                        },
                        Spec {
                            name: Some("edge2"),
                            ..plain("a", "b")
                        },
                    ],
                ),
                "complex" => (
                    &["a", "b", "c", "d", "e", "f", "g", "h"],
                    &[],
                    &[],
                    vec![
                        plain("a", "b"),
                        plain("a", "c"),
                        plain("b", "d"),
                        plain("b", "e"),
                        plain("c", "f"),
                        plain("c", "g"),
                        plain("d", "h"),
                        plain("e", "h"),
                        plain("f", "h"),
                        plain("g", "h"),
                    ],
                ),
                "compound" => (
                    &["a", "b", "c", "group"],
                    &["group"],
                    &[("a", "group"), ("b", "group")],
                    vec![plain("a", "c"), plain("b", "c")],
                ),
                "minlen" => (
                    &["a", "b"],
                    &[],
                    &[],
                    vec![Spec {
                        label: EdgeLabel {
                            minlen: 3,
                            ..EdgeLabel::default()
                        },
                        ..plain("a", "b")
                    }],
                ),
                "compound_single_leaf_tb" | "compound_single_leaf_lr" => {
                    (&["a", "g"], &["g"], &[("a", "g")], vec![])
                }
                "compound_chain_tb" | "compound_chain_lr" => (
                    &["a", "b", "c", "g"],
                    &["g"],
                    &[("a", "g"), ("b", "g"), ("c", "g")],
                    vec![plain("a", "b"), plain("b", "c")],
                ),
                "compound_nested_tb" | "compound_nested_lr" => (
                    &["a", "b", "c", "inner", "outer"],
                    &["inner", "outer"],
                    &[
                        ("a", "inner"),
                        ("b", "inner"),
                        ("inner", "outer"),
                        ("c", "outer"),
                    ],
                    vec![plain("a", "b"), plain("b", "c")],
                ),
                "compound_cross_cluster_tb" | "compound_cross_cluster_lr" => (
                    &["a", "b", "g1", "g2"],
                    &["g1", "g2"],
                    &[("a", "g1"), ("b", "g2")],
                    vec![plain("a", "b")],
                ),
                "compound_empty_inner" => (
                    &["a", "inner_empty", "outer"],
                    &["inner_empty", "outer"],
                    &[("a", "outer"), ("inner_empty", "outer")],
                    vec![],
                ),
                "compound_fork_join" => (
                    &["a", "l", "r", "z", "g"],
                    &["g"],
                    &[("l", "g"), ("r", "g")],
                    vec![
                        plain("a", "l"),
                        plain("a", "r"),
                        plain("l", "z"),
                        plain("r", "z"),
                    ],
                ),
                other => panic!("the reference holds a case no graph is built for: {other}"),
            }
        }

        /// `value`'s member `key` as a number.
        fn number(value: &Value, key: &str) -> Option<f64> {
            value.get(key).and_then(Value::as_f64)
        }

        /// The reference case `case` laid out as dagre-rs lays it out.
        fn laid_out(case: &Value) -> LayoutGraph {
            let name = case.get("name").and_then(Value::as_str).unwrap_or_default();
            let (order, clusters, parents, edges) = graph(name);
            let mut g = LayoutGraph::with_options(GraphOptions {
                directed: true,
                multigraph: true,
                compound: true,
            });
            for v in order {
                let mut label = NodeLabel::default();
                if !clusters.contains(v)
                    && let Some(node) = case.get("nodes").and_then(|nodes| nodes.get(*v))
                {
                    label.width = number(node, "width").unwrap_or_default();
                    label.height = number(node, "height").unwrap_or_default();
                }
                g.set_node(*v, Some(label));
            }
            for (child, parent) in parents {
                g.set_parent(child, Some(parent));
            }
            for spec in edges {
                g.set_edge(spec.v, spec.w, Some(spec.label), spec.name);
            }
            let options = case.get("opts").cloned().unwrap_or(Value::Null);
            let defaults = LayoutOptions::default();
            let rankdir = match options.get("rankdir").and_then(Value::as_str) {
                Some("LR") => RankDir::LR,
                Some("BT") => RankDir::BT,
                Some("RL") => RankDir::RL,
                _ => RankDir::TB,
            };
            pipeline::layout(
                &mut g,
                Some(LayoutOptions {
                    rankdir,
                    nodesep: number(&options, "nodesep").unwrap_or(defaults.nodesep),
                    edgesep: number(&options, "edgesep").unwrap_or(defaults.edgesep),
                    ranksep: number(&options, "ranksep").unwrap_or(defaults.ranksep),
                    marginx: number(&options, "marginx").unwrap_or(defaults.marginx),
                    marginy: number(&options, "marginy").unwrap_or(defaults.marginy),
                }),
            );
            g
        }

        /// Every difference of `g` from dagre.js's layout of `case`, said.
        fn differences(case: &Value, g: &LayoutGraph) -> Vec<String> {
            let name = case.get("name").and_then(Value::as_str).unwrap_or_default();
            let near = |ours: Option<f64>, theirs: Option<f64>| match (ours, theirs) {
                (Some(ours), Some(theirs)) => (ours - theirs).abs() <= SLACK,
                (ours, theirs) => ours.is_none() && theirs.is_none(),
            };
            let mut found = Vec::new();
            let nodes = case
                .get("nodes")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            for (v, theirs) in &nodes {
                let ours = g.node(v).cloned().unwrap_or_default();
                for (what, mine, reference) in [
                    ("x", ours.x, number(theirs, "x")),
                    ("y", ours.y, number(theirs, "y")),
                ] {
                    if !near(mine, reference) {
                        found.push(format!(
                            "{name}: node {v} {what} {mine:?}, dagre.js {reference:?}"
                        ));
                    }
                }
                let rank = theirs.get("rank").and_then(Value::as_i64);
                if rank.is_some() && ours.rank.map(i64::from) != rank {
                    found.push(format!(
                        "{name}: node {v} rank {:?}, dagre.js {rank:?}",
                        ours.rank
                    ));
                }
                let order = theirs.get("order").and_then(Value::as_i64);
                let mine = ours.order.and_then(|order| i64::try_from(order).ok());
                if order.is_some() && mine != order {
                    found.push(format!(
                        "{name}: node {v} order {mine:?}, dagre.js {order:?}"
                    ));
                }
            }
            for theirs in case
                .get("edges")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                let v = theirs.get("v").and_then(Value::as_str).unwrap_or_default();
                let w = theirs.get("w").and_then(Value::as_str).unwrap_or_default();
                // dagre-rs drops a point that repeats the one before it
                // (the pipeline's step 25); the reference is read alike.
                let mut reference: Vec<(f64, f64)> = theirs
                    .get("points")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|point| {
                        (
                            number(point, "x").unwrap_or_default(),
                            number(point, "y").unwrap_or_default(),
                        )
                    })
                    .collect();
                reference.dedup_by(|second, first| {
                    (second.0 - first.0).abs() < 1e-4 && (second.1 - first.1).abs() < 1e-4
                });
                // The edge of ours through dagre.js's points, its label
                // where dagre.js puts it, or none where it has no label.
                let label = (number(&theirs, "x"), number(&theirs, "y"));
                let ours = g
                    .edges()
                    .into_iter()
                    .filter(|edge| edge.v == v && edge.w == w)
                    .filter_map(|edge| g.edge_by_obj(&edge).cloned())
                    .find(|ours| {
                        ours.points.len() == reference.len()
                            && ours.points.iter().zip(&reference).all(|(point, theirs)| {
                                (point.x - theirs.0).abs() <= SLACK
                                    && (point.y - theirs.1).abs() <= SLACK
                            })
                            && near(ours.x, label.0)
                            && near(ours.y, label.1)
                    });
                if ours.is_none() {
                    found.push(format!(
                        "{name}: no edge {v} -> {w} through {reference:?}, its label at {label:?}"
                    ));
                }
            }
            let size: &GraphLabel = g.graph_label();
            let graph = case.get("graph").cloned().unwrap_or(Value::Null);
            for (what, mine, reference) in [
                ("width", size.width, number(&graph, "width")),
                ("height", size.height, number(&graph, "height")),
            ] {
                if !near(Some(mine), reference) {
                    found.push(format!(
                        "{name}: graph {what} {mine}, dagre.js {reference:?}"
                    ));
                }
            }
            found
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn every_reference_graph_is_laid_out_as_dagre_js_lays_it_out() {
            let reference: Value = atomos_json::from_str(include_str!(
                "../../tests/fixtures/layered/dagre-js-reference.json"
            ))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let cases = reference
                .get("cases")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            assert_eq!(cases.len(), 30, "the reference holds thirty cases");
            let found: Vec<String> = cases
                .iter()
                .flat_map(|case| differences(case, &laid_out(case)))
                .collect();
            assert!(found.is_empty(), "{}", found.join("\n"));
        }
    }
}
