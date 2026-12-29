// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/position/bk.rs`; changed by atomos: the four
//! alignments a type of their own (`Alignment`) in place of the map's keys
//! `dl`, `dr`, `ul` and `ur`, in the same order, onto the typed working graph,
//! the medians by integer halves in place of a float's floor and ceiling, the
//! option of one alignment alone (`align`) and the log line not taken, and
//! names in words (`separation`).
//!
//! The horizontal coordinates of a layered drawing, by the method of
//! Brandes and Koepf ("Fast and Simple Horizontal Coordinate Assignment",
//! Graph Drawing 2001, with the corrections of Brandes, Walter and Zink,
//! 2020).
//!
//! The nodes are first marked where two edges between the same two ranks
//! conflict: an edge that crosses an inner segment -- a piece of a long edge
//! between two of its dummies -- (type 1), and an inner segment that crosses
//! a cluster's border (type 2), so that long edges and borders run straight.
//! Then four alignments are made, from the top and from the bottom, each
//! from the left and from the right: each node joins a block with one of the
//! median neighbours it has in the rank before, where no conflict and no
//! earlier alignment stands in the way, and each block is placed as far
//! towards its side as the separations between neighbours in a rank allow.
//! The four are shifted onto the narrowest of them, and each node is given
//! the mean of its two median coordinates among the four.

use std::collections::{BTreeMap, BTreeSet};

use crate::layered::graph::Graph;
use crate::layered::labels::{BorderType, Dummy, LabelPos, LayoutGraph, NodeLabel};
use crate::layered::util::build_layer_matrix;

/// The pairs of nodes whose edge conflicts with another, each as its two
/// ends in their own order.
type Conflicts = BTreeSet<(String, String)>;

/// Each node's horizontal coordinate.
pub(crate) type PositionMap = BTreeMap<String, f64>;

/// One of the four alignments: from the top or from the bottom, from the
/// left or from the right.
///
/// The variants are declared in the order of the names dagre keys the
/// alignments by -- `dl`, `dr`, `ul`, `ur` --, the order its map gives
/// them in, so that [`balance`] takes the medians among equal coordinates
/// in dagre's order; [`ALIGNMENTS`] holds the order they are made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Alignment {
    /// From the bottom, from the left: dagre's `dl`.
    DownLeft,
    /// From the bottom, from the right: dagre's `dr`.
    DownRight,
    /// From the top, from the left: dagre's `ul`.
    UpLeft,
    /// From the top, from the right: dagre's `ur`.
    UpRight,
}

impl Alignment {
    /// Whether it aligns each node with its predecessors, from the top.
    fn is_upward(self) -> bool {
        matches!(self, Self::UpLeft | Self::UpRight)
    }

    /// Whether it compacts towards the right.
    fn is_rightward(self) -> bool {
        matches!(self, Self::UpRight | Self::DownRight)
    }
}

/// The four alignments in dagre's order, which they are made in and which
/// settles a tie between two as narrow.
const ALIGNMENTS: [Alignment; 4] = [
    Alignment::UpLeft,
    Alignment::UpRight,
    Alignment::DownLeft,
    Alignment::DownRight,
];

/// The four alignments' coordinates.
type XssMap = BTreeMap<Alignment, PositionMap>;

/// What a pass of the compaction sets for one block.
type SetCoordinate<'a> = dyn Fn(&Graph<(), f64>, &mut PositionMap, &str) + 'a;

/// The blocks a pass of the compaction visits after one.
type NextBlocks = dyn Fn(&Graph<(), f64>, &str) -> Vec<String>;

/// The blocks of one alignment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AlignmentResult {
    /// Each node's block, by the block's first node.
    root: BTreeMap<String, String>,
    /// Each node's next node in its block, the last one's the block's first.
    align: BTreeMap<String, String>,
}

/// Each node's horizontal coordinate: the mean of its two median
/// coordinates among the four alignments.
pub(crate) fn position_x(g: &LayoutGraph) -> PositionMap {
    let layering = build_layer_matrix(g);
    let mut conflicts = find_type1_conflicts(g, &layering);
    conflicts.extend(find_type2_conflicts(g, &layering));

    let mut xss = XssMap::new();
    for alignment in ALIGNMENTS {
        let (from_top, from_right) = (alignment.is_upward(), alignment.is_rightward());
        let ranks: Vec<Vec<String>> = if from_top {
            layering.clone()
        } else {
            layering.iter().rev().cloned().collect()
        };
        let adjusted: Vec<Vec<String>> = if from_right {
            ranks
                .iter()
                .map(|layer| layer.iter().rev().cloned().collect())
                .collect()
        } else {
            ranks
        };
        let neighbours = |v: &str| {
            if from_top {
                g.predecessors(v).unwrap_or_default()
            } else {
                g.successors(v).unwrap_or_default()
            }
        };
        let blocks = vertical_alignment(&adjusted, &conflicts, &neighbours);
        let mut xs = horizontal_compaction(g, &adjusted, &blocks.root, &blocks.align, from_right);
        if from_right {
            for x in xs.values_mut() {
                *x = -*x;
            }
        }
        xss.insert(alignment, xs);
    }

    let (narrowest, smallest) = find_smallest_width_alignment(g, &xss);
    align_coordinates(&mut xss, narrowest, &smallest);
    balance(&xss)
}

/// The type 1 conflicts of `layering`: each edge that is no inner segment
/// and crosses one, the inner segment kept straight.
fn find_type1_conflicts(g: &LayoutGraph, layering: &[Vec<String>]) -> Conflicts {
    let mut conflicts = Conflicts::new();
    for (previous, layer) in layering.iter().zip(layering.iter().skip(1)) {
        let mut k0 = 0;
        let mut scan_position = 0;
        for (i, v) in layer.iter().enumerate() {
            let w = find_other_inner_segment_node(g, v);
            // A node of the layering has its order; one without reads as
            // past the previous rank's end, as dagre reads it.
            let k1 = w
                .as_deref()
                .and_then(|w| g.node(w))
                .and_then(|label| label.order)
                .unwrap_or(previous.len());
            if w.is_some() || layer.last() == Some(v) {
                for scan_node in layer.iter().take(i + 1).skip(scan_position) {
                    let scan_is_dummy =
                        g.node(scan_node).is_some_and(|label| label.dummy.is_some());
                    let predecessors = g.predecessors(scan_node).unwrap_or_default();
                    for (u, u_label) in predecessors
                        .iter()
                        .filter_map(|u| g.node(u).map(|label| (u, label)))
                    {
                        let u_position = u_label.order.unwrap_or(0);
                        if (u_position < k0 || k1 < u_position)
                            && !(u_label.dummy.is_some() && scan_is_dummy)
                        {
                            add_conflict(&mut conflicts, u, scan_node);
                        }
                    }
                }
                scan_position = i + 1;
                k0 = k1;
            }
        }
    }
    conflicts
}

/// The type 2 conflicts of `layering`: each inner segment that crosses a
/// cluster's border segment, the border kept straight.
fn find_type2_conflicts(g: &LayoutGraph, layering: &[Vec<String>]) -> Conflicts {
    let mut conflicts = Conflicts::new();
    for (north, south) in layering.iter().zip(layering.iter().skip(1)) {
        let mut previous_north: Option<usize> = None;
        let mut next_north: Option<usize> = None;
        let mut south_position = 0;
        for (south_lookahead, v) in south.iter().enumerate() {
            let border_above = g
                .node(v)
                .filter(|label| label.dummy == Some(Dummy::Border))
                .and_then(|_| g.predecessors(v))
                .and_then(|predecessors| predecessors.first().cloned())
                .and_then(|first| g.node(&first).map(|label| label.order.unwrap_or(0)));
            if let Some(order) = border_above {
                next_north = Some(order);
                let range = (south_position, south_lookahead);
                scan_type2(g, &mut conflicts, south, range, previous_north, order);
                south_position = south_lookahead;
                previous_north = next_north;
            }
            // After every node, as dagre's loop does: the scan up to the
            // rank's end, past the last border found.
            let range = (south_position, south.len());
            scan_type2(g, &mut conflicts, south, range, next_north, north.len());
        }
    }
    conflicts
}

/// Marks each inner segment into the nodes of `south` from `range.0` up
/// to `range.1` whose upper end lies before `previous_border` -- none is
/// before no border -- or after `next_border`.
fn scan_type2(
    g: &LayoutGraph,
    conflicts: &mut Conflicts,
    south: &[String],
    range: (usize, usize),
    previous_border: Option<usize>,
    next_border: usize,
) {
    let (from, to) = range;
    for v in south.iter().take(to).skip(from) {
        if g.node(v).is_none_or(|label| label.dummy.is_none()) {
            continue;
        }
        for u in g.predecessors(v).unwrap_or_default() {
            let order = g
                .node(&u)
                .filter(|label| label.dummy.is_some())
                .map(|label| label.order.unwrap_or(0));
            if let Some(order) = order
                && (previous_border.is_some_and(|border| order < border) || order > next_border)
            {
                add_conflict(conflicts, &u, v);
            }
        }
    }
}

/// The dummy before dummy `v` on its long edge, where `v` is a dummy and
/// has one: the upper end of the inner segment into `v`.
fn find_other_inner_segment_node(g: &LayoutGraph, v: &str) -> Option<String> {
    g.node(v).filter(|label| label.dummy.is_some())?;
    g.predecessors(v)?
        .into_iter()
        .find(|u| g.node(u).is_some_and(|label| label.dummy.is_some()))
}

/// Marks the edge between `v` and `w`, in either direction, as conflicting.
fn add_conflict(conflicts: &mut Conflicts, v: &str, w: &str) {
    let (v, w) = if v > w { (w, v) } else { (v, w) };
    conflicts.insert((v.to_owned(), w.to_owned()));
}

/// Whether the edge between `v` and `w`, in either direction, conflicts.
fn has_conflict(conflicts: &Conflicts, v: &str, w: &str) -> bool {
    let (v, w) = if v > w { (w, v) } else { (v, w) };
    conflicts.contains(&(v.to_owned(), w.to_owned()))
}

/// The blocks of one alignment of `layering`: each node, rank by rank,
/// joins the block of a median neighbour `neighbours` gives it -- the left
/// one first, then the right one -- where the edge to it is no conflict and
/// it lies right of the last node aligned in this rank.
fn vertical_alignment(
    layering: &[Vec<String>],
    conflicts: &Conflicts,
    neighbours: &dyn Fn(&str) -> Vec<String>,
) -> AlignmentResult {
    let mut root: BTreeMap<String, String> = BTreeMap::new();
    let mut align: BTreeMap<String, String> = BTreeMap::new();
    // The positions in this layering, which may run against the nodes'
    // orders where the alignment runs from the right.
    let mut position: BTreeMap<String, usize> = BTreeMap::new();
    for layer in layering {
        for (order, v) in layer.iter().enumerate() {
            root.insert(v.clone(), v.clone());
            align.insert(v.clone(), v.clone());
            position.insert(v.clone(), order);
        }
    }

    for layer in layering {
        let mut previous: Option<usize> = None;
        for v in layer {
            let mut candidates = neighbours(v);
            if candidates.is_empty() {
                continue;
            }
            candidates.sort_by_key(|w| position.get(w.as_str()).copied().unwrap_or(0));
            // The lower and the upper median: one for an odd count.
            let (low, high) = ((candidates.len() - 1) / 2, candidates.len() / 2);
            let medians = candidates.iter().take(high + 1).skip(low);
            for (w, &w_position) in
                medians.filter_map(|w| position.get(w.as_str()).map(|at| (w, at)))
            {
                if align.get(v.as_str()).map(String::as_str) == Some(v.as_str())
                    && previous.is_none_or(|previous| previous < w_position)
                    && !has_conflict(conflicts, v, w)
                    && let Some(w_root) = root.get(w.as_str()).cloned()
                {
                    align.insert(w.clone(), v.clone());
                    root.insert(v.clone(), w_root.clone());
                    align.insert(v.clone(), w_root);
                    previous = Some(w_position);
                }
            }
        }
    }

    AlignmentResult { root, align }
}

/// Visits every block of `block_graph` after the blocks `next` gives for
/// it, depth first, and sets each one's coordinate by `set` once they are.
fn iterate(
    block_graph: &Graph<(), f64>,
    xs: &mut PositionMap,
    set: &SetCoordinate<'_>,
    next: &NextBlocks,
) {
    let mut stack: Vec<String> = block_graph.nodes();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    while let Some(block) = stack.pop() {
        if visited.contains(&block) {
            set(block_graph, xs, &block);
        } else {
            visited.insert(block.clone());
            stack.push(block.clone());
            stack.extend(next(block_graph, &block));
        }
    }
}

/// The coordinates of one alignment: each block placed as far left as the
/// separations from its left neighbours allow, then moved right where its
/// right neighbours leave room -- but a cluster's border on the side the
/// alignment runs from -- and each node given its block's coordinate.
fn horizontal_compaction(
    g: &LayoutGraph,
    layering: &[Vec<String>],
    root: &BTreeMap<String, String>,
    align: &BTreeMap<String, String>,
    from_right: bool,
) -> PositionMap {
    let mut xs = PositionMap::new();
    let block_graph = build_block_graph(g, layering, root, from_right);
    let border_type = if from_right {
        BorderType::Left
    } else {
        BorderType::Right
    };

    // The smallest coordinates, from the left neighbours.
    let smallest = |block_graph: &Graph<(), f64>, xs: &mut PositionMap, block: &str| {
        let x = block_graph
            .in_edges(block, None)
            .unwrap_or_default()
            .iter()
            .fold(0.0_f64, |x, edge| {
                let left = xs.get(&edge.v).copied().unwrap_or(0.0);
                let separation = block_graph.edge_by_obj(edge).copied().unwrap_or(0.0);
                x.max(left + separation)
            });
        xs.insert(block.to_owned(), x);
    };
    let predecessors = |block_graph: &Graph<(), f64>, block: &str| {
        block_graph.predecessors(block).unwrap_or_default()
    };
    iterate(&block_graph, &mut xs, &smallest, &predecessors);

    // The greatest coordinates, from the right neighbours.
    let greatest = |block_graph: &Graph<(), f64>, xs: &mut PositionMap, block: &str| {
        let min = block_graph
            .out_edges(block, None)
            .unwrap_or_default()
            .iter()
            .fold(f64::INFINITY, |min, edge| {
                let right = xs.get(&edge.w).copied().unwrap_or(0.0);
                let separation = block_graph.edge_by_obj(edge).copied().unwrap_or(0.0);
                min.min(right - separation)
            });
        if min < f64::INFINITY
            && g.node(block)
                .is_some_and(|label| label.border_type != Some(border_type))
        {
            let current = xs.get(block).copied().unwrap_or(0.0);
            xs.insert(block.to_owned(), current.max(min));
        }
    };
    let successors = |block_graph: &Graph<(), f64>, block: &str| {
        block_graph.successors(block).unwrap_or_default()
    };
    iterate(&block_graph, &mut xs, &greatest, &successors);

    // Every node of a block at its first node's coordinate.
    for (v, v_root) in align
        .keys()
        .filter_map(|v| root.get(v).map(|v_root| (v, v_root)))
    {
        let x = xs.get(v_root).copied().unwrap_or(0.0);
        xs.insert(v.clone(), x);
    }
    xs
}

/// The graph of the blocks: an edge from each block to the next one right
/// of it in a rank, weighted by the largest separation the two need in any
/// rank.
fn build_block_graph(
    g: &LayoutGraph,
    layering: &[Vec<String>],
    root: &BTreeMap<String, String>,
    from_right: bool,
) -> Graph<(), f64> {
    let mut block_graph: Graph<(), f64> = Graph::new();
    let label = g.graph_label();
    let (nodesep, edgesep) = (label.nodesep, label.edgesep);
    for layer in layering {
        let mut u: Option<&String> = None;
        for (v, v_root) in layer
            .iter()
            .filter_map(|v| root.get(v).map(|v_root| (v, v_root)))
        {
            block_graph.set_node(v_root.clone(), None);
            if let Some(u) = u
                && let Some(u_root) = root.get(u)
            {
                let separation = g.node(v).zip(g.node(u)).map_or(0.0, |(v_label, u_label)| {
                    separation(nodesep, edgesep, from_right, v_label, u_label)
                });
                let widest = block_graph
                    .edge(u_root, v_root, None)
                    .copied()
                    .unwrap_or(0.0);
                block_graph.set_edge(
                    u_root.clone(),
                    v_root.clone(),
                    Some(separation.max(widest)),
                    None,
                );
            }
            u = Some(v);
        }
    }
    block_graph
}

/// The distance node `v`'s centre needs from node `w`'s, `w` left of it:
/// half of each one's width, shifted where its label lies right of its
/// edge, and half of the separation each needs -- `edgesep` a dummy's,
/// `nodesep` a node's. The terms are added in dagre's order, so that the
/// sum is rounded as dagre rounds it.
fn separation(nodesep: f64, edgesep: f64, from_right: bool, v: &NodeLabel, w: &NodeLabel) -> f64 {
    // A label right of its edge shifts the node's centre by half its width,
    // against the sign of `half`.
    let shift = |label: &NodeLabel, half: f64| match label.labelpos {
        LabelPos::Right => Some(-half),
        LabelPos::Centre => None,
    };
    let turned = |delta: f64| if from_right { delta } else { -delta };
    let apart = |label: &NodeLabel| {
        if label.dummy.is_some() {
            edgesep
        } else {
            nodesep
        }
    };
    let mut sum = 0.0;
    sum += v.width / 2.0;
    if let Some(delta) = shift(v, -v.width / 2.0) {
        sum += turned(delta);
    }
    sum += apart(v) / 2.0;
    sum += apart(w) / 2.0;
    sum += w.width / 2.0;
    if let Some(delta) = shift(w, w.width / 2.0) {
        sum += turned(delta);
    }
    sum
}

/// The narrowest of the four alignments, nodes' widths counted, and which
/// it is; of two as narrow, the first in [`ALIGNMENTS`]' order.
fn find_smallest_width_alignment(g: &LayoutGraph, xss: &XssMap) -> (Alignment, PositionMap) {
    let mut best: Option<(f64, Alignment, &PositionMap)> = None;
    for (key, xs) in ALIGNMENTS
        .iter()
        .filter_map(|&key| xss.get(&key).map(|xs| (key, xs)))
    {
        let (mut min, mut max) = (f64::INFINITY, f64::NEG_INFINITY);
        for (v, &x) in xs {
            let half = g.node(v).map_or(0.0, |label| label.width) / 2.0;
            max = max.max(x + half);
            min = min.min(x - half);
        }
        let width = max - min;
        if width < best.map_or(f64::INFINITY, |(narrowest, _, _)| narrowest) {
            best = Some((width, key, xs));
        }
    }
    best.map_or_else(
        || (Alignment::UpLeft, PositionMap::new()),
        |(_, key, xs)| (key, xs.clone()),
    )
}

/// Shifts every alignment but `align_to_key` onto `align_to`: one from the
/// left so that its least coordinate is `align_to`'s, one from the right so
/// that its greatest is.
fn align_coordinates(xss: &mut XssMap, align_to_key: Alignment, align_to: &PositionMap) {
    if align_to.is_empty() {
        return;
    }
    let align_to_min = align_to.values().copied().fold(f64::INFINITY, f64::min);
    let align_to_max = align_to.values().copied().fold(f64::NEG_INFINITY, f64::max);
    let shifted = xss
        .iter_mut()
        .filter(|(key, xs)| **key != align_to_key && !xs.is_empty());
    for (key, xs) in shifted {
        let delta = if key.is_rightward() {
            align_to_max - xs.values().copied().fold(f64::NEG_INFINITY, f64::max)
        } else {
            align_to_min - xs.values().copied().fold(f64::INFINITY, f64::min)
        };
        if delta.abs() > f64::EPSILON {
            for x in xs.values_mut() {
                *x += delta;
            }
        }
    }
}

/// Each node's coordinate: the mean of the node's two median coordinates
/// among the four alignments.
fn balance(xss: &XssMap) -> PositionMap {
    let Some(ul) = xss.get(&Alignment::UpLeft) else {
        return PositionMap::new();
    };
    ul.keys()
        .map(|v| {
            let mut values: Vec<f64> = xss
                .values()
                .map(|xs| xs.get(v).copied().unwrap_or(0.0))
                .collect();
            values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let median = |index: usize| values.get(index).copied().unwrap_or(0.0);
            (v.clone(), f64::midpoint(median(1), median(2)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        Alignment, Conflicts, PositionMap, XssMap, add_conflict, align_coordinates, balance,
        find_smallest_width_alignment, find_type1_conflicts, find_type2_conflicts, has_conflict,
        horizontal_compaction, position_x, vertical_alignment,
    };
    use crate::layered::graph::Graph;
    use crate::layered::labels::{Dummy, EdgeLabel, GraphLabel, LabelPos, LayoutGraph, NodeLabel};

    fn new_graph() -> LayoutGraph {
        let mut g = Graph::new();
        g.set_graph_label(GraphLabel::default());
        g
    }

    fn node(rank: i32, order: usize) -> NodeLabel {
        NodeLabel {
            rank: Some(rank),
            order: Some(order),
            ..Default::default()
        }
    }

    fn node_w(rank: i32, order: usize, width: f64) -> NodeLabel {
        NodeLabel {
            rank: Some(rank),
            order: Some(order),
            width,
            ..Default::default()
        }
    }

    fn node_wd(rank: i32, order: usize, width: f64, dummy: Dummy) -> NodeLabel {
        NodeLabel {
            rank: Some(rank),
            order: Some(order),
            width,
            dummy: Some(dummy),
            ..Default::default()
        }
    }

    fn node_wdl(
        rank: i32,
        order: usize,
        width: f64,
        dummy: Dummy,
        labelpos: LabelPos,
    ) -> NodeLabel {
        NodeLabel {
            rank: Some(rank),
            order: Some(order),
            width,
            dummy: Some(dummy),
            labelpos,
            ..Default::default()
        }
    }

    /// The crossing a-d over b-c between two ranks of two nodes each.
    fn setup_type1_graph() -> LayoutGraph {
        let mut g = new_graph();
        g.set_node("a".to_string(), Some(node(0, 0)));
        g.set_node("b".to_string(), Some(node(0, 1)));
        g.set_node("c".to_string(), Some(node(1, 0)));
        g.set_node("d".to_string(), Some(node(1, 1)));
        // Set up crossing
        g.set_edge("a", "d", Some(EdgeLabel::default()), None);
        g.set_edge("b", "c", Some(EdgeLabel::default()), None);
        g
    }

    mod type_one_conflicts {
        use super::{find_type1_conflicts, has_conflict, setup_type1_graph};
        use crate::layered::labels::{Dummy, EdgeLabel};
        use crate::layered::util::build_layer_matrix;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn edges_that_cross_nothing_are_no_conflict() {
            let mut g = setup_type1_graph();
            g.remove_edge("a", "d", None);
            g.remove_edge("b", "c", None);
            g.set_edge("a", "c", Some(EdgeLabel::default()), None);
            g.set_edge("b", "d", Some(EdgeLabel::default()), None);

            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "c"));
            assert!(!has_conflict(&conflicts, "b", "d"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn crossing_edges_between_real_nodes_are_no_conflict() {
            let g = setup_type1_graph();
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_crossing_where_only_a_is_a_dummy_is_no_conflict() {
            let mut g = setup_type1_graph();
            g.node_mut("a").unwrap().dummy = Some(Dummy::Edge);
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_crossing_where_only_b_is_a_dummy_is_no_conflict() {
            let mut g = setup_type1_graph();
            g.node_mut("b").unwrap().dummy = Some(Dummy::Edge);
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_crossing_where_only_c_is_a_dummy_is_no_conflict() {
            let mut g = setup_type1_graph();
            g.node_mut("c").unwrap().dummy = Some(Dummy::Edge);
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_crossing_where_only_d_is_a_dummy_is_no_conflict() {
            let mut g = setup_type1_graph();
            g.node_mut("d").unwrap().dummy = Some(Dummy::Edge);
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_edge_from_a_real_a_across_an_inner_segment_conflicts() {
            // a is non-dummy, b,c,d are dummies
            let mut g = setup_type1_graph();
            for v in &["b", "c", "d"] {
                g.node_mut(v).unwrap().dummy = Some(Dummy::Edge);
            }
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            // v=a or v=d => (a,d) is marked, (b,c) is not
            assert!(has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_edge_from_a_real_b_across_an_inner_segment_conflicts() {
            let mut g = setup_type1_graph();
            for v in &["a", "c", "d"] {
                g.node_mut(v).unwrap().dummy = Some(Dummy::Edge);
            }
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            // v=b or v=c => (b,c) is marked, (a,d) is not
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_edge_into_a_real_c_across_an_inner_segment_conflicts() {
            let mut g = setup_type1_graph();
            for v in &["a", "b", "d"] {
                g.node_mut(v).unwrap().dummy = Some(Dummy::Edge);
            }
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            // v=c => (b,c) is marked, (a,d) is not
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_edge_into_a_real_d_across_an_inner_segment_conflicts() {
            let mut g = setup_type1_graph();
            for v in &["a", "b", "c"] {
                g.node_mut(v).unwrap().dummy = Some(Dummy::Edge);
            }
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            // v=d => (a,d) is marked, (b,c) is not
            assert!(has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn two_crossing_inner_segments_are_no_type_one_conflict() {
            let mut g = setup_type1_graph();
            for v in &["a", "b", "c", "d"] {
                g.node_mut(v).unwrap().dummy = Some(Dummy::Edge);
            }
            let layering = build_layer_matrix(&g);
            let conflicts = find_type1_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }
    }

    mod type_two_conflicts {
        use super::{find_type2_conflicts, has_conflict, setup_type1_graph};
        use crate::layered::labels::Dummy;
        use crate::layered::util::build_layer_matrix;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_inner_segment_a_to_d_yields_to_the_border_b_to_c() {
            let mut g = setup_type1_graph();
            // a,d are normal dummies; b,c are border dummies
            g.node_mut("a").unwrap().dummy = Some(Dummy::Edge);
            g.node_mut("d").unwrap().dummy = Some(Dummy::Edge);
            g.node_mut("b").unwrap().dummy = Some(Dummy::Border);
            g.node_mut("c").unwrap().dummy = Some(Dummy::Border);

            let layering = build_layer_matrix(&g);
            let conflicts = find_type2_conflicts(&g, &layering);
            assert!(has_conflict(&conflicts, "a", "d"));
            assert!(!has_conflict(&conflicts, "b", "c"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_inner_segment_b_to_c_yields_to_the_border_a_to_d() {
            let mut g = setup_type1_graph();
            // b,c are normal dummies; a,d are border dummies
            g.node_mut("b").unwrap().dummy = Some(Dummy::Edge);
            g.node_mut("c").unwrap().dummy = Some(Dummy::Edge);
            g.node_mut("a").unwrap().dummy = Some(Dummy::Border);
            g.node_mut("d").unwrap().dummy = Some(Dummy::Border);

            let layering = build_layer_matrix(&g);
            let conflicts = find_type2_conflicts(&g, &layering);
            assert!(!has_conflict(&conflicts, "a", "d"));
            assert!(has_conflict(&conflicts, "b", "c"));
        }
    }

    mod conflict_marks {
        use super::{Conflicts, add_conflict, has_conflict};

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_conflict_holds_in_either_direction() {
            let mut conflicts = Conflicts::new();
            add_conflict(&mut conflicts, "b", "a");
            assert!(has_conflict(&conflicts, "a", "b"));
            assert!(has_conflict(&conflicts, "b", "a"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn one_node_holds_several_conflicts() {
            let mut conflicts = Conflicts::new();
            add_conflict(&mut conflicts, "a", "b");
            add_conflict(&mut conflicts, "a", "c");
            assert!(has_conflict(&conflicts, "a", "b"));
            assert!(has_conflict(&conflicts, "a", "c"));
        }
    }

    mod alignment {
        use super::{Conflicts, add_conflict, new_graph, node, vertical_alignment};
        use crate::layered::labels::EdgeLabel;
        use crate::layered::util::build_layer_matrix;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_node_without_neighbours_aligns_with_itself() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            g.set_node("b".to_string(), Some(node(1, 0)));

            let layering = build_layer_matrix(&g);
            let conflicts = Conflicts::new();

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("a").unwrap(), "a");
            assert_eq!(result.root.get("b").unwrap(), "b");
            assert_eq!(result.align.get("a").unwrap(), "a");
            assert_eq!(result.align.get("b").unwrap(), "b");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_node_aligns_with_its_sole_neighbour() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            g.set_node("b".to_string(), Some(node(1, 0)));
            g.set_edge("a", "b", None, None);

            let layering = build_layer_matrix(&g);
            let conflicts = Conflicts::new();

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("a").unwrap(), "a");
            assert_eq!(result.root.get("b").unwrap(), "a");
            assert_eq!(result.align.get("a").unwrap(), "b");
            assert_eq!(result.align.get("b").unwrap(), "a");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_node_aligns_with_its_left_median_where_it_can() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            g.set_node("b".to_string(), Some(node(0, 1)));
            g.set_node("c".to_string(), Some(node(1, 0)));
            g.set_edge("a", "c", None, None);
            g.set_edge("b", "c", None, None);

            let layering = build_layer_matrix(&g);
            let conflicts = Conflicts::new();

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("a").unwrap(), "a");
            assert_eq!(result.root.get("b").unwrap(), "b");
            assert_eq!(result.root.get("c").unwrap(), "a");
            assert_eq!(result.align.get("a").unwrap(), "c");
            assert_eq!(result.align.get("b").unwrap(), "b");
            assert_eq!(result.align.get("c").unwrap(), "a");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn alignment_does_not_depend_on_the_order_nodes_were_named() {
            let mut g = new_graph();
            // Insert in non-alphabetical order
            g.set_node("b".to_string(), Some(node(0, 1)));
            g.set_node("c".to_string(), Some(node(1, 0)));
            g.set_node("z".to_string(), Some(node(0, 0)));
            g.set_edge("z", "c", None, None);
            g.set_edge("b", "c", None, None);

            let layering = build_layer_matrix(&g);
            let conflicts = Conflicts::new();

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("z").unwrap(), "z");
            assert_eq!(result.root.get("b").unwrap(), "b");
            assert_eq!(result.root.get("c").unwrap(), "z");
            assert_eq!(result.align.get("z").unwrap(), "c");
            assert_eq!(result.align.get("b").unwrap(), "b");
            assert_eq!(result.align.get("c").unwrap(), "z");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_node_aligns_with_its_right_median_where_the_left_is_taken() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            g.set_node("b".to_string(), Some(node(0, 1)));
            g.set_node("c".to_string(), Some(node(1, 0)));
            g.set_edge("a", "c", None, None);
            g.set_edge("b", "c", None, None);

            let layering = build_layer_matrix(&g);
            let mut conflicts = Conflicts::new();
            add_conflict(&mut conflicts, "a", "c");

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("a").unwrap(), "a");
            assert_eq!(result.root.get("b").unwrap(), "b");
            assert_eq!(result.root.get("c").unwrap(), "b");
            assert_eq!(result.align.get("a").unwrap(), "a");
            assert_eq!(result.align.get("b").unwrap(), "c");
            assert_eq!(result.align.get("c").unwrap(), "b");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_node_aligns_with_neither_median_where_both_are_taken() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            g.set_node("b".to_string(), Some(node(0, 1)));
            g.set_node("c".to_string(), Some(node(1, 0)));
            g.set_node("d".to_string(), Some(node(1, 1)));
            g.set_edge("a", "d", None, None);
            g.set_edge("b", "c", None, None);
            g.set_edge("b", "d", None, None);

            let layering = build_layer_matrix(&g);
            let conflicts = Conflicts::new();

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("a").unwrap(), "a");
            assert_eq!(result.root.get("b").unwrap(), "b");
            assert_eq!(result.root.get("c").unwrap(), "b");
            assert_eq!(result.root.get("d").unwrap(), "d");
            assert_eq!(result.align.get("a").unwrap(), "a");
            assert_eq!(result.align.get("b").unwrap(), "c");
            assert_eq!(result.align.get("c").unwrap(), "b");
            assert_eq!(result.align.get("d").unwrap(), "d");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_odd_count_of_neighbours_has_one_median() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            g.set_node("b".to_string(), Some(node(0, 1)));
            g.set_node("c".to_string(), Some(node(0, 2)));
            g.set_node("d".to_string(), Some(node(1, 0)));
            g.set_edge("a", "d", None, None);
            g.set_edge("b", "d", None, None);
            g.set_edge("c", "d", None, None);

            let layering = build_layer_matrix(&g);
            let conflicts = Conflicts::new();

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("a").unwrap(), "a");
            assert_eq!(result.root.get("b").unwrap(), "b");
            assert_eq!(result.root.get("c").unwrap(), "c");
            assert_eq!(result.root.get("d").unwrap(), "b");
            assert_eq!(result.align.get("a").unwrap(), "a");
            assert_eq!(result.align.get("b").unwrap(), "d");
            assert_eq!(result.align.get("c").unwrap(), "c");
            assert_eq!(result.align.get("d").unwrap(), "b");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn blocks_reach_across_several_ranks() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            g.set_node("b".to_string(), Some(node(1, 0)));
            g.set_node("c".to_string(), Some(node(1, 1)));
            g.set_node("d".to_string(), Some(node(2, 0)));
            g.set_edge("a", "b", Some(EdgeLabel::default()), None);
            g.set_edge("b", "d", Some(EdgeLabel::default()), None);
            g.set_edge("a", "c", Some(EdgeLabel::default()), None);
            g.set_edge("c", "d", Some(EdgeLabel::default()), None);

            let layering = build_layer_matrix(&g);
            let conflicts = Conflicts::new();

            let result = vertical_alignment(&layering, &conflicts, &|v: &str| {
                g.predecessors(v).unwrap_or_default()
            });
            assert_eq!(result.root.get("a").unwrap(), "a");
            assert_eq!(result.root.get("b").unwrap(), "a");
            assert_eq!(result.root.get("c").unwrap(), "c");
            assert_eq!(result.root.get("d").unwrap(), "a");
            assert_eq!(result.align.get("a").unwrap(), "b");
            assert_eq!(result.align.get("b").unwrap(), "d");
            assert_eq!(result.align.get("c").unwrap(), "c");
            assert_eq!(result.align.get("d").unwrap(), "a");
        }
    }

    mod compaction {
        use std::collections::BTreeMap;

        use super::{horizontal_compaction, new_graph, node, node_w, node_wd, node_wdl};
        use crate::layered::labels::{Dummy, LabelPos};
        use crate::layered::util::build_layer_matrix;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_single_node_lies_at_the_origin() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node(0, 0)));
            let root = BTreeMap::from([("a".to_string(), "a".to_string())]);
            let align = BTreeMap::from([("a".to_string(), "a".to_string())]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn neighbouring_nodes_are_apart_by_the_node_separation() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 100.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 100.0)));
            g.set_node("b".to_string(), Some(node_w(0, 1, 200.0)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], 100.0 / 2.0 + 100.0 + 200.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn neighbouring_dummies_are_apart_by_the_edge_separation() {
            let mut g = new_graph();
            g.graph_label_mut().edgesep = 20.0;
            g.set_node("a".to_string(), Some(node_wd(0, 0, 100.0, Dummy::Edge)));
            g.set_node("b".to_string(), Some(node_wd(0, 1, 200.0, Dummy::Edge)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], 100.0 / 2.0 + 20.0 + 200.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_nodes_of_a_block_share_their_centre() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node_w(0, 0, 100.0)));
            g.set_node("b".to_string(), Some(node_w(1, 0, 200.0)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "a".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "b".to_string()),
                ("b".to_string(), "a".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], 0.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn blocks_are_apart_by_their_widest_separation() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 75.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 100.0)));
            g.set_node("b".to_string(), Some(node_w(1, 1, 200.0)));
            g.set_node("c".to_string(), Some(node_w(1, 0, 50.0)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "a".to_string()),
                ("c".to_string(), "c".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "b".to_string()),
                ("b".to_string(), "a".to_string()),
                ("c".to_string(), "c".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 50.0 / 2.0 + 75.0 + 200.0 / 2.0);
            assert_eq!(xs["b"], 50.0 / 2.0 + 75.0 + 200.0 / 2.0);
            assert_eq!(xs["c"], 0.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn classes_are_apart_by_their_separation() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 75.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 100.0)));
            g.set_node("b".to_string(), Some(node_w(0, 1, 200.0)));
            g.set_node("c".to_string(), Some(node_w(1, 0, 50.0)));
            g.set_node("d".to_string(), Some(node_w(1, 1, 80.0)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "c".to_string()),
                ("d".to_string(), "b".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "d".to_string()),
                ("c".to_string(), "c".to_string()),
                ("d".to_string(), "b".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], 100.0 / 2.0 + 75.0 + 200.0 / 2.0);
            assert_eq!(
                xs["c"],
                100.0 / 2.0 + 75.0 + 200.0 / 2.0 - 80.0 / 2.0 - 75.0 - 50.0 / 2.0
            );
            assert_eq!(xs["d"], 100.0 / 2.0 + 75.0 + 200.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_class_moves_by_the_largest_separation_from_the_left() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 75.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 50.0)));
            g.set_node("b".to_string(), Some(node_w(0, 1, 150.0)));
            g.set_node("c".to_string(), Some(node_w(1, 0, 60.0)));
            g.set_node("d".to_string(), Some(node_w(1, 1, 70.0)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "a".to_string()),
                ("d".to_string(), "b".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "c".to_string()),
                ("b".to_string(), "d".to_string()),
                ("c".to_string(), "a".to_string()),
                ("d".to_string(), "b".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], 50.0 / 2.0 + 75.0 + 150.0 / 2.0);
            assert_eq!(xs["c"], 0.0);
            assert_eq!(xs["d"], 50.0 / 2.0 + 75.0 + 150.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_class_moves_by_the_largest_separation_from_the_right() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 75.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 50.0)));
            g.set_node("b".to_string(), Some(node_w(0, 1, 70.0)));
            g.set_node("c".to_string(), Some(node_w(1, 0, 60.0)));
            g.set_node("d".to_string(), Some(node_w(1, 1, 150.0)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "a".to_string()),
                ("d".to_string(), "b".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "c".to_string()),
                ("b".to_string(), "d".to_string()),
                ("c".to_string(), "a".to_string()),
                ("d".to_string(), "b".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], 60.0 / 2.0 + 75.0 + 150.0 / 2.0);
            assert_eq!(xs["c"], 0.0);
            assert_eq!(xs["d"], 60.0 / 2.0 + 75.0 + 150.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_class_shift_carries_on_to_the_next_class() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 75.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 50.0)));
            g.set_node("b".to_string(), Some(node_w(0, 1, 50.0)));
            g.set_node("c".to_string(), Some(node_w(1, 0, 50.0)));
            g.set_node("d".to_string(), Some(node_w(1, 1, 50.0)));
            g.set_node("e".to_string(), Some(node_w(1, 2, 50.0)));
            g.set_node("f".to_string(), Some(node_w(2, 0, 50.0)));
            g.set_node("g".to_string(), Some(node_w(2, 1, 50.0)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "c".to_string()),
                ("d".to_string(), "d".to_string()),
                ("e".to_string(), "b".to_string()),
                ("f".to_string(), "f".to_string()),
                ("g".to_string(), "d".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "e".to_string()),
                ("c".to_string(), "c".to_string()),
                ("d".to_string(), "g".to_string()),
                ("e".to_string(), "b".to_string()),
                ("f".to_string(), "f".to_string()),
                ("g".to_string(), "d".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            // Use f as reference, everything is relative
            assert_eq!(xs["a"], xs["b"] - 50.0 / 2.0 - 75.0 - 50.0 / 2.0);
            assert_eq!(xs["b"], xs["e"]);
            assert_eq!(xs["c"], xs["f"]);
            assert_eq!(xs["d"], xs["c"] + 50.0 / 2.0 + 75.0 + 50.0 / 2.0);
            assert_eq!(xs["e"], xs["d"] + 50.0 / 2.0 + 75.0 + 50.0 / 2.0);
            assert_eq!(xs["g"], xs["f"] + 50.0 / 2.0 + 75.0 + 50.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_label_on_its_edge_keeps_the_dummy_centred() {
            let mut g = new_graph();
            g.graph_label_mut().edgesep = 50.0;
            g.set_node("a".to_string(), Some(node_wd(0, 0, 100.0, Dummy::Edge)));
            g.set_node(
                "b".to_string(),
                Some(node_wdl(0, 1, 200.0, Dummy::EdgeLabel, LabelPos::Centre)),
            );
            g.set_node("c".to_string(), Some(node_wd(0, 2, 300.0, Dummy::Edge)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "c".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "c".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], xs["a"] + 100.0 / 2.0 + 50.0 + 200.0 / 2.0);
            assert_eq!(xs["c"], xs["b"] + 200.0 / 2.0 + 50.0 + 300.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_label_right_of_its_edge_shifts_the_dummy() {
            let mut g = new_graph();
            g.graph_label_mut().edgesep = 50.0;
            g.set_node("a".to_string(), Some(node_wd(0, 0, 100.0, Dummy::Edge)));
            g.set_node(
                "b".to_string(),
                Some(node_wdl(0, 1, 200.0, Dummy::EdgeLabel, LabelPos::Right)),
            );
            g.set_node("c".to_string(), Some(node_wd(0, 2, 300.0, Dummy::Edge)));
            let root = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "c".to_string()),
            ]);
            let align = BTreeMap::from([
                ("a".to_string(), "a".to_string()),
                ("b".to_string(), "b".to_string()),
                ("c".to_string(), "c".to_string()),
            ]);
            let layering = build_layer_matrix(&g);
            let xs = horizontal_compaction(&g, &layering, &root, &align, false);
            assert_eq!(xs["a"], 0.0);
            assert_eq!(xs["b"], xs["a"] + 100.0 / 2.0 + 50.0 + 0.0);
            assert_eq!(xs["c"], xs["b"] + 200.0 + 50.0 + 300.0 / 2.0);
        }
    }

    mod shifting {
        use std::collections::BTreeMap;

        use super::{Alignment, XssMap, align_coordinates};

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn every_alignment_of_one_node_shifts_onto_the_narrowest() {
            let mut xss: XssMap = BTreeMap::new();
            xss.insert(Alignment::UpLeft, BTreeMap::from([("a".to_string(), 50.0)]));
            xss.insert(
                Alignment::UpRight,
                BTreeMap::from([("a".to_string(), 100.0)]),
            );
            xss.insert(
                Alignment::DownLeft,
                BTreeMap::from([("a".to_string(), 50.0)]),
            );
            xss.insert(
                Alignment::DownRight,
                BTreeMap::from([("a".to_string(), 200.0)]),
            );

            let align_to = xss[&Alignment::UpLeft].clone();
            align_coordinates(&mut xss, Alignment::UpLeft, &align_to);

            assert_eq!(xss[&Alignment::UpLeft]["a"], 50.0);
            assert_eq!(xss[&Alignment::UpRight]["a"], 50.0);
            assert_eq!(xss[&Alignment::DownLeft]["a"], 50.0);
            assert_eq!(xss[&Alignment::DownRight]["a"], 50.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn left_alignments_share_the_least_and_right_ones_the_greatest_coordinate() {
            let mut xss: XssMap = BTreeMap::new();
            xss.insert(
                Alignment::UpLeft,
                BTreeMap::from([("a".to_string(), 50.0), ("b".to_string(), 1000.0)]),
            );
            xss.insert(
                Alignment::UpRight,
                BTreeMap::from([("a".to_string(), 100.0), ("b".to_string(), 900.0)]),
            );
            xss.insert(
                Alignment::DownLeft,
                BTreeMap::from([("a".to_string(), 150.0), ("b".to_string(), 800.0)]),
            );
            xss.insert(
                Alignment::DownRight,
                BTreeMap::from([("a".to_string(), 200.0), ("b".to_string(), 700.0)]),
            );

            let align_to = xss[&Alignment::UpLeft].clone();
            align_coordinates(&mut xss, Alignment::UpLeft, &align_to);

            assert_eq!(xss[&Alignment::UpLeft]["a"], 50.0);
            assert_eq!(xss[&Alignment::UpLeft]["b"], 1000.0);
            assert_eq!(xss[&Alignment::UpRight]["a"], 200.0);
            assert_eq!(xss[&Alignment::UpRight]["b"], 1000.0);
            assert_eq!(xss[&Alignment::DownLeft]["a"], 50.0);
            assert_eq!(xss[&Alignment::DownLeft]["b"], 700.0);
            assert_eq!(xss[&Alignment::DownRight]["a"], 500.0);
            assert_eq!(xss[&Alignment::DownRight]["b"], 1000.0);
        }
    }

    mod narrowest {
        use std::collections::BTreeMap;

        use super::{Alignment, XssMap, find_smallest_width_alignment, new_graph};
        use crate::layered::labels::NodeLabel;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_narrowest_alignment_is_found() {
            let mut g = new_graph();
            g.set_node(
                "a".to_string(),
                Some(NodeLabel {
                    width: 50.0,
                    ..Default::default()
                }),
            );
            g.set_node(
                "b".to_string(),
                Some(NodeLabel {
                    width: 50.0,
                    ..Default::default()
                }),
            );

            let mut xss: XssMap = BTreeMap::new();
            xss.insert(
                Alignment::UpLeft,
                BTreeMap::from([("a".to_string(), 0.0), ("b".to_string(), 1000.0)]),
            );
            xss.insert(
                Alignment::UpRight,
                BTreeMap::from([("a".to_string(), -5.0), ("b".to_string(), 1000.0)]),
            );
            xss.insert(
                Alignment::DownLeft,
                BTreeMap::from([("a".to_string(), 5.0), ("b".to_string(), 2000.0)]),
            );
            xss.insert(
                Alignment::DownRight,
                BTreeMap::from([("a".to_string(), 0.0), ("b".to_string(), 200.0)]),
            );

            let (key, _xs) = find_smallest_width_alignment(&g, &xss);
            assert_eq!(key, Alignment::DownRight);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_narrowest_alignment_counts_the_nodes_widths() {
            let mut g = new_graph();
            g.set_node(
                "a".to_string(),
                Some(NodeLabel {
                    width: 50.0,
                    ..Default::default()
                }),
            );
            g.set_node(
                "b".to_string(),
                Some(NodeLabel {
                    width: 50.0,
                    ..Default::default()
                }),
            );
            g.set_node(
                "c".to_string(),
                Some(NodeLabel {
                    width: 200.0,
                    ..Default::default()
                }),
            );

            let mut xss: XssMap = BTreeMap::new();
            xss.insert(
                Alignment::UpLeft,
                BTreeMap::from([
                    ("a".to_string(), 0.0),
                    ("b".to_string(), 100.0),
                    ("c".to_string(), 75.0),
                ]),
            );
            xss.insert(
                Alignment::UpRight,
                BTreeMap::from([
                    ("a".to_string(), 0.0),
                    ("b".to_string(), 100.0),
                    ("c".to_string(), 80.0),
                ]),
            );
            xss.insert(
                Alignment::DownLeft,
                BTreeMap::from([
                    ("a".to_string(), 0.0),
                    ("b".to_string(), 100.0),
                    ("c".to_string(), 85.0),
                ]),
            );
            xss.insert(
                Alignment::DownRight,
                BTreeMap::from([
                    ("a".to_string(), 0.0),
                    ("b".to_string(), 100.0),
                    ("c".to_string(), 90.0),
                ]),
            );

            let (key, _xs) = find_smallest_width_alignment(&g, &xss);
            assert_eq!(key, Alignment::UpLeft);
        }
    }

    mod balancing {
        use std::collections::BTreeMap;

        use super::{Alignment, XssMap, balance};

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_shared_median_is_the_coordinate() {
            let mut xss: XssMap = BTreeMap::new();
            xss.insert(Alignment::UpLeft, BTreeMap::from([("a".to_string(), 0.0)]));
            xss.insert(
                Alignment::UpRight,
                BTreeMap::from([("a".to_string(), 100.0)]),
            );
            xss.insert(
                Alignment::DownLeft,
                BTreeMap::from([("a".to_string(), 100.0)]),
            );
            xss.insert(
                Alignment::DownRight,
                BTreeMap::from([("a".to_string(), 200.0)]),
            );

            let result = balance(&xss);
            assert_eq!(result["a"], 100.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn two_different_medians_are_averaged() {
            let mut xss: XssMap = BTreeMap::new();
            xss.insert(Alignment::UpLeft, BTreeMap::from([("a".to_string(), 0.0)]));
            xss.insert(
                Alignment::UpRight,
                BTreeMap::from([("a".to_string(), 75.0)]),
            );
            xss.insert(
                Alignment::DownLeft,
                BTreeMap::from([("a".to_string(), 125.0)]),
            );
            xss.insert(
                Alignment::DownRight,
                BTreeMap::from([("a".to_string(), 200.0)]),
            );

            let result = balance(&xss);
            assert_eq!(result["a"], 100.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn every_node_is_balanced_on_its_own() {
            let mut xss: XssMap = BTreeMap::new();
            xss.insert(
                Alignment::UpLeft,
                BTreeMap::from([("a".to_string(), 0.0), ("b".to_string(), 50.0)]),
            );
            xss.insert(
                Alignment::UpRight,
                BTreeMap::from([("a".to_string(), 75.0), ("b".to_string(), 0.0)]),
            );
            xss.insert(
                Alignment::DownLeft,
                BTreeMap::from([("a".to_string(), 125.0), ("b".to_string(), 60.0)]),
            );
            xss.insert(
                Alignment::DownRight,
                BTreeMap::from([("a".to_string(), 200.0), ("b".to_string(), 75.0)]),
            );

            let result = balance(&xss);
            assert_eq!(result["a"], 100.0);
            assert_eq!(result["b"], 55.0);
        }
    }

    mod positioning {
        use super::{new_graph, node_w, node_wd, position_x};
        use crate::layered::labels::{Dummy, EdgeLabel};

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_lone_node_lies_at_the_origin() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node_w(0, 0, 100.0)));
            let result = position_x(&g);
            assert_eq!(result["a"], 0.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_block_of_two_lies_at_the_origin() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node_w(0, 0, 100.0)));
            g.set_node("b".to_string(), Some(node_w(1, 0, 100.0)));
            g.set_edge("a", "b", Some(EdgeLabel::default()), None);
            let result = position_x(&g);
            assert_eq!(result["a"], 0.0);
            assert_eq!(result["b"], 0.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_block_of_different_widths_lies_at_the_origin() {
            let mut g = new_graph();
            g.set_node("a".to_string(), Some(node_w(0, 0, 40.0)));
            g.set_node("b".to_string(), Some(node_w(1, 0, 500.0)));
            g.set_node("c".to_string(), Some(node_w(2, 0, 20.0)));
            g.set_edge("a", "b", Some(EdgeLabel::default()), None);
            g.set_edge("b", "c", Some(EdgeLabel::default()), None);
            let result = position_x(&g);
            assert_eq!(result["a"], 0.0);
            assert_eq!(result["b"], 0.0);
            assert_eq!(result["c"], 0.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_node_above_two_alike_is_centred_over_them() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 10.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 20.0)));
            g.set_node("b".to_string(), Some(node_w(1, 0, 50.0)));
            g.set_node("c".to_string(), Some(node_w(1, 1, 50.0)));
            g.set_edge("a", "b", Some(EdgeLabel::default()), None);
            g.set_edge("a", "c", Some(EdgeLabel::default()), None);

            let pos = position_x(&g);
            let a = pos["a"];
            assert_eq!(pos["b"], a - (25.0 + 5.0));
            assert_eq!(pos["c"], a + (25.0 + 5.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn blocks_beside_an_aligned_block_move_aside() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 10.0;
            g.set_node("a".to_string(), Some(node_w(0, 0, 50.0)));
            g.set_node("b".to_string(), Some(node_w(0, 1, 60.0)));
            g.set_node("c".to_string(), Some(node_w(1, 0, 70.0)));
            g.set_node("d".to_string(), Some(node_w(1, 1, 80.0)));
            g.set_edge("b", "c", Some(EdgeLabel::default()), None);

            let pos = position_x(&g);
            let b = pos["b"];
            let c = b;
            assert_eq!(pos["a"], b - 60.0 / 2.0 - 10.0 - 50.0 / 2.0);
            assert_eq!(pos["b"], b);
            assert_eq!(pos["c"], c);
            assert_eq!(pos["d"], c + 70.0 / 2.0 + 10.0 + 80.0 / 2.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn inner_segments_are_drawn_straight() {
            let mut g = new_graph();
            g.graph_label_mut().nodesep = 10.0;
            g.graph_label_mut().edgesep = 10.0;
            g.set_node("a".to_string(), Some(node_wd(0, 0, 50.0, Dummy::Edge)));
            g.set_node("b".to_string(), Some(node_w(0, 1, 60.0)));
            g.set_node("c".to_string(), Some(node_w(1, 0, 70.0)));
            g.set_node("d".to_string(), Some(node_wd(1, 1, 80.0, Dummy::Edge)));
            g.set_edge("b", "c", Some(EdgeLabel::default()), None);
            g.set_edge("a", "d", Some(EdgeLabel::default()), None);

            let pos = position_x(&g);
            let a = pos["a"];
            let d = a;
            assert_eq!(pos["a"], a);
            assert_eq!(pos["b"], a + 50.0 / 2.0 + 10.0 + 60.0 / 2.0);
            assert_eq!(pos["c"], d - 70.0 / 2.0 - 10.0 - 80.0 / 2.0);
            assert_eq!(pos["d"], d);
        }
    }

    mod bounds {
        use super::{
            Alignment, PositionMap, XssMap, align_coordinates, balance,
            find_smallest_width_alignment, find_type1_conflicts, find_type2_conflicts, new_graph,
            node, node_w,
        };
        use crate::layered::util::build_layer_matrix;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
        #[test]
        fn an_alignment_without_the_node_counts_it_at_zero() {
            let mut xss = XssMap::new();
            xss.insert(
                Alignment::UpLeft,
                PositionMap::from([("a".to_owned(), 0.0)]),
            );
            xss.insert(Alignment::UpRight, PositionMap::new());
            xss.insert(
                Alignment::DownLeft,
                PositionMap::from([("a".to_owned(), 20.0)]),
            );
            xss.insert(
                Alignment::DownRight,
                PositionMap::from([("a".to_owned(), 30.0)]),
            );
            // The alignment lacking the node counts it at 0: the medians are 0 and 20.
            assert_eq!(balance(&xss)["a"], 10.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn no_alignments_balance_to_no_coordinates() {
            assert!(balance(&XssMap::new()).is_empty());
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn shifting_onto_an_empty_alignment_changes_nothing() {
            let mut xss = XssMap::new();
            xss.insert(
                Alignment::UpRight,
                PositionMap::from([("a".to_owned(), 7.0)]),
            );
            let before = xss.clone();
            align_coordinates(&mut xss, Alignment::UpLeft, &PositionMap::new());
            assert_eq!(xss, before);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn of_two_alignments_as_narrow_the_first_in_dagres_order_wins() {
            let mut g = new_graph();
            g.set_node("a".to_owned(), Some(node_w(0, 0, 0.0)));
            g.set_node("b".to_owned(), Some(node_w(0, 1, 0.0)));
            let mut xss = XssMap::new();
            for (key, a, b) in [
                (Alignment::UpLeft, 0.0, 100.0),
                (Alignment::UpRight, 0.0, 50.0),
                (Alignment::DownLeft, 10.0, 60.0),
                (Alignment::DownRight, 0.0, 200.0),
            ] {
                xss.insert(
                    key,
                    PositionMap::from([("a".to_owned(), a), ("b".to_owned(), b)]),
                );
            }
            assert_eq!(
                find_smallest_width_alignment(&g, &xss).0,
                Alignment::UpRight
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn no_alignment_at_all_is_the_first_and_empty() {
            let g = new_graph();
            let (key, xs) = find_smallest_width_alignment(&g, &XssMap::new());
            assert_eq!((key, xs.len()), (Alignment::UpLeft, 0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn a_layering_without_two_ranks_has_no_conflicts() {
            let mut g = new_graph();
            g.set_node("a".to_owned(), Some(node(0, 0)));
            let layering = build_layer_matrix(&g);
            assert!(find_type1_conflicts(&g, &layering).is_empty());
            assert!(find_type2_conflicts(&g, &layering).is_empty());
            assert!(find_type1_conflicts(&g, &[]).is_empty());
        }
    }
}
