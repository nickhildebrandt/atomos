// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/types.rs`; changed by atomos: crate-visible in
//! place of public, the graph's label typed in the graph (`LayoutGraph`), a
//! dummy's kind an enum (`Dummy`) in place of a string, the options no figure
//! sets (`Align`, `Acyclicer`, `Ranker`, `RankAlign`, `tie_keep_first`, a label
//! left of its edge) and the node fields no step reads (`e`, `label`, `class`,
//! the paddings, `rx`, `ry`, `shape`, `extra`) not taken, the self-loop's
//! fields named `loop_edge` and `loop_label`, and `Centre` in atomos's
//! spelling.
//!
//! The labels a layout reads and writes: the options it is given, the
//! graph's own label they become, and each node's and edge's label, with
//! the sizes the caller sets and the ranks, orders, coordinates and points
//! the layout's steps set on them.

use crate::layered::graph::{Edge, Graph};

/// The graph a layout works on: its nodes' and edges' labels, and its own.
pub(crate) type LayoutGraph = Graph<NodeLabel, EdgeLabel, GraphLabel>;

/// What a dummy node the layout adds stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dummy {
    /// A point of a long edge, one on each rank it crosses.
    Edge,
    /// The point of a long edge where its label is drawn.
    EdgeLabel,
    /// A stand-in for an edge's label while ranks are assigned.
    EdgeProxy,
    /// A self-loop, beside its node.
    SelfEdge,
    /// A side or the top or bottom of a cluster.
    Border,
    /// The root of the nesting graph.
    Root,
}

/// What a caller asks of a layout; dagre.js's defaults where it asks
/// nothing.
#[derive(Debug, Clone)]
pub(crate) struct LayoutOptions {
    /// The direction the ranks run in.
    pub(crate) rankdir: RankDir,
    /// The space between two nodes of one rank.
    pub(crate) nodesep: f64,
    /// The space between two edges' dummy nodes of one rank.
    pub(crate) edgesep: f64,
    /// The space between two ranks.
    pub(crate) ranksep: f64,
    /// The margin left and right of the drawing.
    pub(crate) marginx: f64,
    /// The margin above and below the drawing.
    pub(crate) marginy: f64,
}

impl Default for LayoutOptions {
    fn default() -> Self {
        Self {
            rankdir: RankDir::TB,
            nodesep: 50.0,
            edgesep: 20.0,
            ranksep: 50.0,
            marginx: 0.0,
            marginy: 0.0,
        }
    }
}

/// A point of the drawing.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Point {
    /// Its distance from the left.
    pub(crate) x: f64,
    /// Its distance from the top.
    pub(crate) y: f64,
}

impl Point {
    /// The point at `x`, `y`.
    pub(crate) fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }
}

/// A self-loop set aside while the ranks are assigned and ordered.
#[derive(Debug, Clone)]
pub(crate) struct SelfEdge {
    /// The loop.
    pub(crate) edge: Edge,
    /// Its label.
    pub(crate) label: EdgeLabel,
}

/// The direction the ranks run in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RankDir {
    /// Top to bottom.
    #[default]
    TB,
    /// Bottom to top.
    BT,
    /// Left to right.
    LR,
    /// Right to left.
    RL,
}

/// The graph's own label: the options the layout was given, what its steps
/// hand on to one another, and the drawing's size.
#[derive(Debug, Clone)]
pub(crate) struct GraphLabel {
    /// The drawing's width, margins included.
    pub(crate) width: f64,
    /// The drawing's height, margins included.
    pub(crate) height: f64,
    /// Whether the graph has clusters.
    pub(crate) compound: bool,
    /// As [`LayoutOptions::rankdir`].
    pub(crate) rankdir: RankDir,
    /// As [`LayoutOptions::nodesep`].
    pub(crate) nodesep: f64,
    /// As [`LayoutOptions::edgesep`].
    pub(crate) edgesep: f64,
    /// As [`LayoutOptions::ranksep`], halved once room is made for the
    /// edges' labels.
    pub(crate) ranksep: f64,
    /// As [`LayoutOptions::marginx`].
    pub(crate) marginx: f64,
    /// As [`LayoutOptions::marginy`].
    pub(crate) marginy: f64,
    /// The nesting graph's root while it is in the graph.
    pub(crate) nesting_root: Option<String>,
    /// The root of a layer graph the ordering builds.
    pub(crate) root: Option<String>,
    /// How many ranks each level of nesting takes; one at least, as
    /// dagre.js's nesting always sets it, so that the ranks the edges'
    /// labels take are not removed as empty.
    pub(crate) node_rank_factor: Option<f64>,
    /// The first dummy node of each long edge's chain.
    pub(crate) dummy_chains: Vec<String>,
}

impl Default for GraphLabel {
    fn default() -> Self {
        Self {
            width: 0.0,
            height: 0.0,
            compound: false,
            rankdir: RankDir::TB,
            nodesep: 50.0,
            edgesep: 20.0,
            ranksep: 50.0,
            marginx: 0.0,
            marginy: 0.0,
            nesting_root: None,
            root: None,
            node_rank_factor: Some(1.0),
            dummy_chains: Vec::new(),
        }
    }
}

/// The side of a cluster a border node stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BorderType {
    /// The left side.
    Left,
    /// The right side.
    Right,
}

/// Where an edge's label lies against its edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LabelPos {
    /// On it.
    #[default]
    Centre,
    /// Right of it.
    Right,
}

/// A node's label: its size, which the caller sets, and what the layout
/// sets on it.
#[derive(Debug, Clone)]
pub(crate) struct NodeLabel {
    /// Its width.
    pub(crate) width: f64,
    /// Its height.
    pub(crate) height: f64,
    /// Its centre's distance from the left, once placed.
    pub(crate) x: Option<f64>,
    /// Its centre's distance from the top, once placed.
    pub(crate) y: Option<f64>,
    /// Its rank, once assigned.
    pub(crate) rank: Option<i32>,
    /// Its place within its rank, once ordered.
    pub(crate) order: Option<usize>,
    /// What it stands for, where it is a dummy node.
    pub(crate) dummy: Option<Dummy>,
    /// The side of its cluster it stands for, where it is a border node.
    pub(crate) border_type: Option<BorderType>,
    /// A cluster's border node above its first rank.
    pub(crate) border_top: Option<String>,
    /// A cluster's border node below its last rank.
    pub(crate) border_bottom: Option<String>,
    /// A cluster's left border nodes, one on each of its ranks.
    pub(crate) border_left: Vec<String>,
    /// A cluster's right border nodes, one on each of its ranks.
    pub(crate) border_right: Vec<String>,
    /// A cluster's first rank.
    pub(crate) min_rank: Option<i32>,
    /// A cluster's last rank.
    pub(crate) max_rank: Option<i32>,
    /// Where the label of the edge a dummy node stands for lies.
    pub(crate) labelpos: LabelPos,
    /// The label of the edge a dummy node of a long edge stands for.
    pub(crate) edge_label: Option<Box<EdgeLabel>>,
    /// The edge a dummy node stands for.
    pub(crate) edge_obj: Option<Edge>,
    /// The self-loops set aside from it.
    pub(crate) self_edges: Vec<SelfEdge>,
    /// The self-loop a self-loop's dummy node stands for.
    pub(crate) loop_edge: Option<Edge>,
    /// That self-loop's label.
    pub(crate) loop_label: Option<EdgeLabel>,
}

impl Default for NodeLabel {
    fn default() -> Self {
        Self {
            width: 0.0,
            height: 0.0,
            x: None,
            y: None,
            rank: None,
            order: None,
            dummy: None,
            border_type: None,
            border_top: None,
            border_bottom: None,
            border_left: Vec::new(),
            border_right: Vec::new(),
            min_rank: None,
            max_rank: None,
            labelpos: LabelPos::Centre,
            edge_label: None,
            edge_obj: None,
            self_edges: Vec::new(),
            loop_edge: None,
            loop_label: None,
        }
    }
}

/// An edge's label: its length, weight and label, which the caller sets,
/// and what the layout sets on it.
#[derive(Debug, Clone)]
pub(crate) struct EdgeLabel {
    /// The fewest ranks it spans.
    pub(crate) minlen: i32,
    /// How much its length counts when ranks are assigned and nodes placed.
    pub(crate) weight: i32,
    /// Its label's width.
    pub(crate) width: f64,
    /// Its label's height.
    pub(crate) height: f64,
    /// The space between it and a label beside it.
    pub(crate) label_offset: f64,
    /// Where its label lies against it.
    pub(crate) labelpos: LabelPos,
    /// The rank its label is drawn at.
    pub(crate) label_rank: Option<f64>,
    /// The points it is drawn through, from its tail to its head.
    pub(crate) points: Vec<Point>,
    /// Its label's centre's distance from the left, once placed.
    pub(crate) x: Option<f64>,
    /// Its label's centre's distance from the top, once placed.
    pub(crate) y: Option<f64>,
    /// Whether the cycle removal turned it round.
    pub(crate) reversed: bool,
    /// Its own name, while it is turned round under another.
    pub(crate) forward_name: Option<String>,
    /// Whether the nesting graph added it.
    pub(crate) nesting_edge: bool,
}

impl Default for EdgeLabel {
    fn default() -> Self {
        Self {
            minlen: 1,
            weight: 1,
            width: 0.0,
            height: 0.0,
            label_offset: 10.0,
            labelpos: LabelPos::Right,
            label_rank: None,
            points: Vec::new(),
            x: None,
            y: None,
            reversed: false,
            forward_name: None,
            nesting_edge: false,
        }
    }
}
