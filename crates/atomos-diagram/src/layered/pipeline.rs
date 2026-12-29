// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/mod.rs`; changed by atomos: the same steps in
//! dagre's order onto the typed working graph and its typed label, the options
//! no figure sets (the acyclicer, the ranker, one alignment alone, the rank
//! alignment, `tie_keep_first`, a label left of its edge) not taken, the cycle
//! removal `atomos-graph`'s, each dummy's kind typed (`Dummy`) in place of a
//! string, and the longer steps cut into helpers named in words.
//!
//! The layered layout's pipeline: Sugiyama's method as dagre runs it, in
//! its 27 steps, on a [`LayoutGraph`] whose nodes carry their sizes and
//! whose edges carry their lengths, weights and labels' sizes.
//!
//! The steps fall into four phases. Cycles are removed by turning edges
//! round ([`acyclic`], over atomos-graph). Ranks are assigned by network
//! simplex on the graph with its clusters nested into it, each edge given
//! a middle rank of its own for its label. Each rank is ordered by
//! barycentre sweeps to reduce crossings, long edges broken into chains of
//! dummy nodes and clusters bounded by border nodes. Coordinates are
//! assigned by Brandes and Koepf's method, and each edge is given the
//! points it is drawn through, from its tail's side to its head's.
//! Between them the steps here make room for the edges' labels, set
//! self-loops aside and draw them back beside their node, size each
//! cluster from its border nodes, and move the drawing to its margins.

use super::labels::{
    Dummy, EdgeLabel, GraphLabel, LabelPos, LayoutGraph, LayoutOptions, NodeLabel, Point, RankDir,
    SelfEdge,
};
use super::{
    acyclic, border_segments, coordinate_system, nesting, normalise, order, parent_dummy_chains,
    position, rank, util,
};
use crate::layered::graph::Edge;

/// Lays `g` out with `opts`, dagre.js's defaults where none are given.
///
/// Each node of `g` gives its `width` and `height`, each edge its
/// `minlen`, `weight` and its label's size and side. Each node is given
/// its `x`, `y`, `rank` and `order`, each edge the `points` it is drawn
/// through and, where it has a label, the label's `x` and `y`; the graph's
/// own label is given the drawing's `width` and `height`.
pub(crate) fn layout(g: &mut LayoutGraph, opts: Option<LayoutOptions>) {
    let opts = opts.unwrap_or_default();
    let label = GraphLabel {
        rankdir: opts.rankdir,
        nodesep: opts.nodesep,
        edgesep: opts.edgesep,
        ranksep: opts.ranksep,
        marginx: opts.marginx,
        marginy: opts.marginy,
        compound: g.is_compound(),
        ..GraphLabel::default()
    };
    g.set_graph_label(label);

    // 1. Room for the edges' labels, 2. self-loops set aside, 3. cycles
    // removed.
    make_space_for_edge_labels(g);
    remove_self_edges(g);
    acyclic::run(g);

    // 4-5. The nesting graph and the ranks. dagre.js always nests, a graph
    // without clusters too: the nesting sets the rank factor and joins the
    // graph's components.
    let compound = g.graph_label().compound;
    let nesting_root = nesting::run(g);
    let mut ranked = util::as_non_compound_graph(g);
    rank::rank(&mut ranked);
    for v in ranked.nodes() {
        copy_rank(&ranked, g, &v);
    }

    // 6. Proxies for the labels, 7. empty ranks removed, 8. the nesting
    // graph removed, 9. the ranks from 0, 10. the clusters' ranks, 11. the
    // proxies removed.
    inject_edge_label_proxies(g);
    util::remove_empty_ranks(g);
    nesting::cleanup(g, &nesting_root);
    util::normalise_ranks(g);
    assign_rank_min_max(g);
    remove_edge_label_proxies(g);

    // 12. Long edges broken into chains of dummy nodes, 13. the chains
    // given their clusters, 14. the clusters' border nodes.
    let mut dummy_chains = Vec::new();
    normalise::run(g, &mut dummy_chains);
    g.graph_label_mut().dummy_chains.clone_from(&dummy_chains);
    if compound {
        parent_dummy_chains::parent_dummy_chains(g);
        border_segments::add_border_segments(g);
    }

    // 15. The ranks ordered, 16. the self-loops' dummies set beside their
    // nodes, 17. the direction turned to top to bottom, 18. the
    // coordinates, 19. the self-loops drawn, 20. the clusters sized from
    // their border nodes.
    order::order(g);
    insert_self_edges(g);
    coordinate_system::adjust(g);
    position::position(g);
    position_self_edges(g);
    remove_border_nodes(g);

    // 21. The long edges restored with their points, 22. their labels set
    // beside them, 23. the direction turned back, 24. the drawing moved to
    // its margins, 25. each edge ended on its nodes' sides, with no point
    // twice in a row, 26. a turned edge's points reversed, 27. the turned
    // edges turned back.
    let chains = g.graph_label().dummy_chains.clone();
    normalise::undo(g, &chains);
    fixup_edge_label_coords(g);
    coordinate_system::undo(g);
    translate_graph(g);
    assign_node_intersects(g);
    dedupe_adjacent_edge_points(g);
    reverse_points_for_reversed_edges(g);
    acyclic::undo(g);
}

/// Gives node `v` of `g` its rank in `ranked`; none where either lacks it.
fn copy_rank(ranked: &LayoutGraph, g: &mut LayoutGraph, v: &str) -> Option<()> {
    let rank = ranked.node(v)?.rank?;
    g.node_mut(v)?.rank = Some(rank);
    Some(())
}

/// Makes room for the edges' labels: the rank spacing halved, for each
/// edge will span twice its ranks with its label in the middle, and a
/// label beside its edge widened by its offset across the ranks'
/// direction.
fn make_space_for_edge_labels(g: &mut LayoutGraph) {
    let rankdir = g.graph_label().rankdir;
    g.graph_label_mut().ranksep /= 2.0;
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref()) {
            label.minlen *= 2;
            if label.labelpos != LabelPos::Centre {
                match rankdir {
                    RankDir::TB | RankDir::BT => label.width += label.label_offset,
                    RankDir::LR | RankDir::RL => label.height += label.label_offset,
                }
            }
        }
    }
}

/// Takes every self-loop out of the graph and keeps it, with its label, on
/// its node until [`insert_self_edges`] sets it beside the node.
fn remove_self_edges(g: &mut LayoutGraph) {
    let self_edges: Vec<(Edge, EdgeLabel)> = g
        .edges()
        .into_iter()
        .filter(|edge| edge.v == edge.w)
        .filter_map(|edge| g.edge_by_obj(&edge).cloned().map(|label| (edge, label)))
        .collect();
    for (edge, label) in self_edges {
        g.remove_edge(&edge.v, &edge.w, edge.name.as_deref());
        keep_self_edge(g, edge, label);
    }
}

/// Keeps the self-loop `edge` with its `label` on its node; a node without
/// a label keeps none, and the loop is gone.
fn keep_self_edge(g: &mut LayoutGraph, edge: Edge, label: EdgeLabel) -> Option<()> {
    let node = g.node_mut(&edge.v)?;
    node.self_edges.push(SelfEdge { edge, label });
    Some(())
}

/// Once the ranks are ordered, sets a dummy node for each self-loop right
/// beside its node in its rank, the rest of the rank moved along.
fn insert_self_edges(g: &mut LayoutGraph) {
    for layer in util::build_layer_matrix(g) {
        let mut order_shift = 0_usize;
        for (index, v) in layer.iter().enumerate().filter(|(_, v)| !v.is_empty()) {
            // Every node of a layer has its label: it was found by its rank.
            let (self_edges, rank) = g.node_mut(v).map_or_else(Default::default, |node| {
                node.order = Some(index + order_shift);
                (node.self_edges.clone(), node.rank)
            });
            for self_edge in self_edges {
                order_shift += 1;
                let dummy = NodeLabel {
                    width: self_edge.label.width,
                    height: self_edge.label.height,
                    rank,
                    order: Some(index + order_shift),
                    loop_edge: Some(self_edge.edge),
                    loop_label: Some(self_edge.label),
                    ..NodeLabel::default()
                };
                util::add_dummy_node(g, Dummy::SelfEdge, dummy, "_se");
            }
        }
    }
}

/// Sets a proxy node in the middle rank of each edge whose label has a
/// size, so that the rank its label will take is not removed as empty;
/// [`remove_edge_label_proxies`] reads the rank back once the ranks are
/// final.
fn inject_edge_label_proxies(g: &mut LayoutGraph) {
    let rank_of = |g: &LayoutGraph, v: &str| g.node(v).and_then(|node| node.rank).unwrap_or(0);
    let proxies: Vec<(Edge, i32)> = g
        .edges()
        .into_iter()
        .filter(|edge| {
            g.edge_by_obj(edge)
                .is_some_and(|label| label.width != 0.0 && label.height != 0.0)
        })
        .map(|edge| {
            let (v_rank, w_rank) = (rank_of(g, &edge.v), rank_of(g, &edge.w));
            (edge, (w_rank - v_rank) / 2 + v_rank)
        })
        .collect();
    for (edge, middle) in proxies {
        let proxy = NodeLabel {
            rank: Some(middle),
            edge_obj: Some(edge),
            ..NodeLabel::default()
        };
        util::add_dummy_node(g, Dummy::EdgeProxy, proxy, "_ep");
    }
}

/// Removes the proxies [`inject_edge_label_proxies`] set, each edge given
/// its proxy's rank as the rank its label is drawn at.
fn remove_edge_label_proxies(g: &mut LayoutGraph) {
    for v in dummies(g, Dummy::EdgeProxy) {
        hand_rank_to_label(g, &v);
        g.remove_node(&v);
    }
}

/// Gives the edge the proxy `v` stands for the proxy's rank as the rank its
/// label is drawn at.
fn hand_rank_to_label(g: &mut LayoutGraph, v: &str) -> Option<()> {
    let proxy = g.node(v)?;
    let (rank, edge) = (proxy.rank, proxy.edge_obj.clone()?);
    g.edge_mut(&edge.v, &edge.w, edge.name.as_deref())?
        .label_rank = rank.map(f64::from);
    Some(())
}

/// Gives each cluster its first and last rank: its top and bottom border
/// nodes' ranks.
fn assign_rank_min_max(g: &mut LayoutGraph) {
    for v in g.nodes() {
        assign_rank_span(g, &v);
    }
}

/// Gives node `v` its first and last rank where it is a cluster.
fn assign_rank_span(g: &mut LayoutGraph, v: &str) -> Option<()> {
    let node = g.node(v)?;
    let first = g.node(node.border_top.as_ref()?)?.rank?;
    let last = g.node(node.border_bottom.as_ref()?)?.rank?;
    let node = g.node_mut(v)?;
    node.min_rank = Some(first);
    node.max_rank = Some(last);
    Some(())
}

/// Moves the drawing so that its nodes and edges' labels begin at its
/// margins, and gives the graph's label the drawing's size. The edges'
/// points move with it but do not count to its extent, as in dagre.js.
fn translate_graph(g: &mut LayoutGraph) {
    let (margin_x, margin_y) = (g.graph_label().marginx, g.graph_label().marginy);
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let mut extend = |x: f64, y: f64, width: f64, height: f64| {
        min_x = min_x.min(x - width / 2.0);
        max_x = max_x.max(x + width / 2.0);
        min_y = min_y.min(y - height / 2.0);
        max_y = max_y.max(y + height / 2.0);
    };
    for v in g.nodes() {
        if let Some(node) = g.node(&v)
            && let (Some(x), Some(y)) = (node.x, node.y)
        {
            extend(x, y, node.width, node.height);
        }
    }
    for edge in g.edges() {
        if let Some(label) = g.edge_by_obj(&edge)
            && let (Some(x), Some(y)) = (label.x, label.y)
        {
            extend(x, y, label.width, label.height);
        }
    }
    // A graph with nothing placed keeps its place and its size of none.
    if min_x == f64::INFINITY {
        return;
    }
    let (dx, dy) = (margin_x - min_x, margin_y - min_y);
    for v in g.nodes() {
        if let Some(node) = g.node_mut(&v) {
            node.x = node.x.map(|x| x + dx);
            node.y = node.y.map(|y| y + dy);
        }
    }
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref()) {
            label.x = label.x.map(|x| x + dx);
            label.y = label.y.map(|y| y + dy);
            for point in &mut label.points {
                point.x += dx;
                point.y += dy;
            }
        }
    }
    let graph = g.graph_label_mut();
    graph.width = max_x - min_x + 2.0 * margin_x;
    graph.height = max_y - min_y + 2.0 * margin_y;
}

/// A node's centre, the origin for a coordinate it lacks.
fn centre(node: &NodeLabel) -> Point {
    Point::new(node.x.unwrap_or(0.0), node.y.unwrap_or(0.0))
}

/// Ends each edge on its nodes' sides: the point where the line from its
/// first point (or its head's centre) leaves its tail, before its points,
/// and where the line from its last point (or its tail's centre) enters
/// its head, after them.
fn assign_node_intersects(g: &mut LayoutGraph) {
    for edge in g.edges() {
        end_on_nodes(g, &edge);
    }
}

/// Ends `edge` on its nodes' sides, as [`assign_node_intersects`] does;
/// an edge one of whose nodes has no label is left as it is.
fn end_on_nodes(g: &mut LayoutGraph, edge: &Edge) -> Option<()> {
    let (tail, head) = g.node(&edge.v).cloned().zip(g.node(&edge.w).cloned())?;
    let label = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref())?;
    let first = label
        .points
        .first()
        .cloned()
        .unwrap_or_else(|| centre(&head));
    let last = label
        .points
        .last()
        .cloned()
        .unwrap_or_else(|| centre(&tail));
    label.points.insert(0, util::intersect_node(&tail, &first));
    label.points.push(util::intersect_node(&head, &last));
    Some(())
}

/// Sets each edge's label that asks to lie right of its edge beside it, its
/// width back to its own once [`make_space_for_edge_labels`] widened it.
fn fixup_edge_label_coords(g: &mut LayoutGraph) {
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref())
            && let Some(x) = label.x
            && label.labelpos == LabelPos::Right
        {
            label.width -= label.label_offset;
            label.x = Some(x + label.width / 2.0 + label.label_offset);
        }
    }
}

/// How close two points of an edge may lie and still be one: 1/10000 of a
/// pixel, far below the grid of a tenth of a pixel the drawing is held to.
const DEDUPE_EPSILON: f64 = 1e-4;

/// Drops each point of an edge that lies on the point before it, so that
/// no edge is drawn with a piece of no length: an edge's end on its node
/// and the first or last point of its chain of dummies can meet.
fn dedupe_adjacent_edge_points(g: &mut LayoutGraph) {
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref()) {
            label.points.dedup_by(|later, earlier| {
                (later.x - earlier.x).abs() < DEDUPE_EPSILON
                    && (later.y - earlier.y).abs() < DEDUPE_EPSILON
            });
        }
    }
}

/// Reverses the points of each edge the cycle removal turned round, so
/// that they run from the edge's own tail to its own head.
fn reverse_points_for_reversed_edges(g: &mut LayoutGraph) {
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref())
            && label.reversed
        {
            label.points.reverse();
        }
    }
}

/// A cluster's width, height and centre from its border nodes: across from
/// its last left to its last right border node, down from its top to its
/// bottom border node, as dagre.js's `removeBorderNodes` measures
/// it; none for a node that is no cluster.
fn cluster_box(g: &LayoutGraph, node: &NodeLabel) -> Option<(f64, f64, f64, f64)> {
    let left = node.border_left.iter().rfind(|v| !v.is_empty())?;
    let right = node.border_right.iter().rfind(|v| !v.is_empty())?;
    let left_x = g.node(left)?.x?;
    let right_x = g.node(right)?.x?;
    let top_y = g.node(node.border_top.as_ref()?)?.y?;
    let bottom_y = g.node(node.border_bottom.as_ref()?)?.y?;
    let width = (right_x - left_x).abs();
    let height = (bottom_y - top_y).abs();
    Some((width, height, left_x + width / 2.0, top_y + height / 2.0))
}

/// Gives each cluster its size and centre from its border nodes, then
/// removes every border node.
fn remove_border_nodes(g: &mut LayoutGraph) {
    for v in g.nodes() {
        if let Some((width, height, x, y)) = g.node(&v).and_then(|node| cluster_box(g, node))
            && let Some(node) = g.node_mut(&v)
        {
            node.width = width;
            node.height = height;
            node.x = Some(x);
            node.y = Some(y);
        }
    }
    for v in dummies(g, Dummy::Border) {
        g.remove_node(&v);
    }
}

/// The dummy nodes of kind `kind`, in the graph's order.
fn dummies(g: &LayoutGraph, kind: Dummy) -> Vec<String> {
    g.nodes()
        .into_iter()
        .filter(|v| g.node(v).is_some_and(|node| node.dummy == Some(kind)))
        .collect()
}

/// Draws each self-loop back beside its node, through its dummy node: out
/// of the node's right side above its middle, round through the dummy's
/// centre and back in below the middle; the loop's label lies at the
/// dummy. The dummy goes.
fn position_self_edges(g: &mut LayoutGraph) {
    let loops: Vec<(String, NodeLabel, Edge, NodeLabel)> = dummies(g, Dummy::SelfEdge)
        .into_iter()
        .filter_map(|v| {
            let dummy = g.node(&v)?.clone();
            let edge = dummy.loop_edge.clone()?;
            let node = g.node(&edge.v)?.clone();
            Some((v, dummy, edge, node))
        })
        .collect();
    for (v, dummy, edge, node) in loops {
        let label = dummy.loop_label.clone().unwrap_or_default();
        let right = node.x.unwrap_or(0.0) + node.width / 2.0;
        let middle = node.y.unwrap_or(0.0);
        let across = dummy.x.unwrap_or(0.0) - right;
        let down = node.height / 2.0;
        let label = EdgeLabel {
            points: vec![
                Point::new(right + 2.0 * across / 3.0, middle - down),
                Point::new(right + 5.0 * across / 6.0, middle - down),
                Point::new(right + across, middle),
                Point::new(right + 5.0 * across / 6.0, middle + down),
                Point::new(right + 2.0 * across / 3.0, middle + down),
            ],
            x: dummy.x,
            y: dummy.y,
            ..label
        };
        g.set_edge(
            edge.v.clone(),
            edge.w.clone(),
            Some(label),
            edge.name.as_deref(),
        );
        g.remove_node(&v);
    }
}

#[cfg(test)]
mod tests {
    use crate::layered::graph::GraphOptions;
    use crate::layered::labels::{EdgeLabel, LayoutGraph, LayoutOptions, NodeLabel};

    /// A compound multigraph, as dagre.js lays every graph out.
    fn compound() -> LayoutGraph {
        LayoutGraph::with_options(GraphOptions {
            directed: true,
            multigraph: true,
            compound: true,
        })
    }

    /// Sets node `v` of `width` by `height`.
    fn node(g: &mut LayoutGraph, v: &str, width: f64, height: f64) {
        let label = NodeLabel {
            width,
            height,
            ..NodeLabel::default()
        };
        g.set_node(v, Some(label));
    }

    /// Sets an edge from `v` to `w` with the default label.
    fn edge(g: &mut LayoutGraph, v: &str, w: &str) {
        g.set_edge(v, w, Some(EdgeLabel::default()), None);
    }

    /// Node `v`'s centre, which the layout gave it.
    fn place(g: &LayoutGraph, v: &str) -> (f64, f64) {
        let node = g.node(v).expect("a node of the graph");
        (
            node.x.expect("the layout gave it its x"),
            node.y.expect("the layout gave it its y"),
        )
    }

    /// The options of dagre.js with `change` made to them.
    fn options(change: impl FnOnce(&mut LayoutOptions)) -> LayoutOptions {
        let mut options = LayoutOptions::default();
        change(&mut options);
        options
    }

    /// Asserts that each of `chain` lies below the one before it.
    fn assert_descending(g: &LayoutGraph, chain: &[&str]) {
        for pair in chain.windows(2) {
            let (above, below) = (place(g, pair[0]).1, place(g, pair[1]).1);
            assert!(
                above < below,
                "{} at {above} lies above {} at {below}",
                pair[0],
                pair[1]
            );
        }
    }

    /// Asserts that every node of `g` was placed.
    fn assert_placed(g: &LayoutGraph) {
        for v in g.nodes() {
            let node = g.node(&v).expect("a node of the graph");
            assert!(node.x.is_some() && node.y.is_some(), "{v} was placed");
        }
    }

    mod layout {
        use super::{assert_descending, assert_placed, compound, edge, node, options, place};
        use crate::layered::labels::{EdgeLabel, LabelPos, LayoutGraph, NodeLabel, Point, RankDir};
        use crate::layered::pipeline::{DEDUPE_EPSILON, layout};

        /// Lays out `chain` as a path of nodes 30 by 20 and asserts that
        /// it descends.
        fn assert_a_chain_descends(chain: &[&str]) {
            let mut g = LayoutGraph::new();
            for v in chain {
                node(&mut g, v, 30.0, 20.0);
            }
            g.set_path(chain, Some(EdgeLabel::default()));
            layout(&mut g, None);
            assert_descending(&g, chain);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn a_single_node_lies_at_half_its_size() {
            let mut g = compound();
            node(&mut g, "a", 50.0, 100.0);
            layout(&mut g, None);
            assert_eq!(place(&g, "a"), (25.0, 50.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn a_single_node_of_a_simple_graph_is_placed() {
            let mut g = LayoutGraph::new();
            node(&mut g, "a", 50.0, 100.0);
            layout(&mut g, None);
            assert_placed(&g);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn an_empty_graph_keeps_a_size_of_none() {
            let mut g = compound();
            layout(&mut g, None);
            assert_eq!(g.node_count(), 0);
            let size = (g.graph_label().width, g.graph_label().height);
            assert_eq!(size, (0.0, 0.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn an_edge_puts_its_tail_above_its_head() {
            let mut g = LayoutGraph::new();
            node(&mut g, "a", 50.0, 100.0);
            node(&mut g, "b", 75.0, 200.0);
            edge(&mut g, "a", "b");
            layout(&mut g, None);
            assert_placed(&g);
            assert_descending(&g, &["a", "b"]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_diamond_is_drawn_in_three_ranks() {
            let mut g = LayoutGraph::new();
            for v in ["a", "b", "c", "d"] {
                node(&mut g, v, 50.0, 50.0);
            }
            for (v, w) in [("a", "b"), ("a", "c"), ("b", "d"), ("c", "d")] {
                edge(&mut g, v, w);
            }
            layout(&mut g, None);
            assert_placed(&g);
            assert_descending(&g, &["a", "b", "d"]);
            assert_descending(&g, &["a", "c", "d"]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_chain_of_five_descends_rank_by_rank() {
            assert_a_chain_descends(&["a", "b", "c", "d", "e"]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_chain_of_seven_descends_rank_by_rank() {
            assert_a_chain_descends(&["a", "b", "c", "d", "e", "f", "g"]);
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: scenario. Oracle: reference.
        #[test]
        fn a_cycle_of_three_is_laid_out_whole() {
            let mut g = LayoutGraph::new();
            for v in ["a", "b", "c"] {
                node(&mut g, v, 30.0, 20.0);
            }
            g.set_path(&["a", "b", "c", "a"], Some(EdgeLabel::default()));
            layout(&mut g, None);
            assert_placed(&g);
            assert!(g.has_edge("c", "a", None), "the turned edge is turned back");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn disconnected_components_are_each_placed() {
            let mut g = LayoutGraph::new();
            for v in ["a", "b", "c", "d"] {
                node(&mut g, v, 30.0, 20.0);
            }
            edge(&mut g, "a", "b");
            edge(&mut g, "c", "d");
            layout(&mut g, None);
            assert_placed(&g);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn separate_chains_each_descend() {
            let mut g = LayoutGraph::new();
            for v in ["a", "b", "c", "d", "e", "f"] {
                node(&mut g, v, 30.0, 20.0);
            }
            g.set_path(&["a", "b", "c"], Some(EdgeLabel::default()));
            g.set_path(&["d", "e", "f"], Some(EdgeLabel::default()));
            layout(&mut g, None);
            assert_placed(&g);
            assert_descending(&g, &["a", "b"]);
            assert_descending(&g, &["d", "e"]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_self_loop_is_drawn_beside_its_node() {
            let mut g = LayoutGraph::new();
            node(&mut g, "a", 100.0, 100.0);
            edge(&mut g, "a", "a");
            layout(&mut g, None);
            let (x, y) = place(&g, "a");
            let label = g.edge("a", "a", None).expect("the loop is drawn back");
            // Five points round the loop, and its two ends on the node.
            assert_eq!(label.points.len(), 7);
            assert!(label.points.iter().all(|point| point.x >= x + 50.0));
            assert_eq!(label.points[3].y, y);
            assert_eq!(g.node_count(), 1, "the loop's dummy is gone");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn a_wide_node_stays_above_its_successor() {
            let mut g = LayoutGraph::new();
            node(&mut g, "a", 1000.0, 50.0);
            node(&mut g, "b", 50.0, 50.0);
            edge(&mut g, "a", "b");
            layout(&mut g, None);
            assert_placed(&g);
            assert_descending(&g, &["a", "b"]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn two_tails_joined_to_two_heads_are_placed() {
            let mut g = LayoutGraph::new();
            for v in ["a", "b", "c", "d"] {
                node(&mut g, v, 50.0, 50.0);
            }
            for (v, w) in [("a", "c"), ("a", "d"), ("b", "c"), ("b", "d")] {
                edge(&mut g, v, w);
            }
            layout(&mut g, None);
            assert_placed(&g);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn an_edge_is_given_points() {
            let mut g = LayoutGraph::new();
            node(&mut g, "a", 50.0, 50.0);
            node(&mut g, "b", 50.0, 50.0);
            edge(&mut g, "a", "b");
            layout(&mut g, None);
            let label = g.edge("a", "b", None).expect("the edge");
            assert_eq!(label.points.len(), 3, "two ends and a bend");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: property. Oracle: reference.
        #[test]
        fn every_node_lies_at_or_beyond_the_origin() {
            let mut g = LayoutGraph::new();
            for v in ["a", "b", "c"] {
                node(&mut g, v, 50.0, 50.0);
            }
            for (v, w) in [("a", "b"), ("a", "c"), ("b", "c")] {
                edge(&mut g, v, w);
            }
            layout(&mut g, None);
            for v in ["a", "b", "c"] {
                let (x, y) = place(&g, v);
                assert!(x >= 0.0 && y >= 0.0, "{v} at ({x}, {y})");
            }
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn nodes_of_one_rank_are_set_apart() {
            let mut g = LayoutGraph::new();
            for v in ["a", "b", "c"] {
                node(&mut g, v, 50.0, 50.0);
            }
            edge(&mut g, "a", "b");
            edge(&mut g, "a", "c");
            layout(&mut g, None);
            assert!((place(&g, "b").0 - place(&g, "c").0).abs() > 1.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_long_edges_label_lies_between_its_ends() {
            let mut g = LayoutGraph::new();
            node(&mut g, "a", 50.0, 100.0);
            node(&mut g, "b", 75.0, 200.0);
            let label = EdgeLabel {
                width: 60.0,
                height: 70.0,
                minlen: 2,
                labelpos: LabelPos::Centre,
                ..EdgeLabel::default()
            };
            g.set_edge("a", "b", Some(label), None);
            layout(&mut g, None);
            let label_y = g.edge("a", "b", None).and_then(|label| label.y);
            let label_y = label_y.expect("the label is placed");
            assert!(place(&g, "a").1 < label_y && label_y < place(&g, "b").1);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn two_unconnected_nodes_are_set_apart_by_the_node_spacing() {
            let mut g = compound();
            node(&mut g, "a", 50.0, 100.0);
            node(&mut g, "b", 75.0, 200.0);
            layout(&mut g, Some(options(|options| options.nodesep = 200.0)));
            assert_eq!(place(&g, "a"), (25.0, 100.0));
            assert_eq!(place(&g, "b"), (50.0 + 200.0 + 75.0 / 2.0, 100.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn two_connected_nodes_are_set_apart_by_the_rank_spacing() {
            let mut g = compound();
            node(&mut g, "a", 50.0, 100.0);
            node(&mut g, "b", 75.0, 200.0);
            edge(&mut g, "a", "b");
            layout(&mut g, Some(options(|options| options.ranksep = 300.0)));
            assert_eq!(place(&g, "a"), (75.0 / 2.0, 100.0 / 2.0));
            assert_eq!(place(&g, "b"), (75.0 / 2.0, 100.0 + 300.0 + 200.0 / 2.0));
            let label = g.edge("a", "b", None).expect("the edge");
            assert_eq!((label.x, label.y), (None, None), "an edge without a label");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn an_edges_label_takes_a_rank_of_its_own() {
            let mut g = compound();
            node(&mut g, "a", 50.0, 100.0);
            node(&mut g, "b", 75.0, 200.0);
            let label = EdgeLabel {
                width: 60.0,
                height: 70.0,
                labelpos: LabelPos::Centre,
                ..EdgeLabel::default()
            };
            g.set_edge("a", "b", Some(label), None);
            layout(&mut g, Some(options(|options| options.ranksep = 300.0)));
            assert_eq!(place(&g, "a"), (75.0 / 2.0, 100.0 / 2.0));
            let b_y = 100.0 + 150.0 + 70.0 + 150.0 + 200.0 / 2.0;
            assert_eq!(place(&g, "b"), (75.0 / 2.0, b_y));
            let label = g.edge("a", "b", None).expect("the edge");
            let label_y = 100.0 + 150.0 + 70.0 / 2.0;
            assert_eq!((label.x, label.y), (Some(75.0 / 2.0), Some(label_y)));
        }

        /// The edge from `a` to `b` of a two-node graph laid out in
        /// `rankdir` with its label of 60 by 70 on `side`: its label's
        /// place, the point its edge passes the label at, and the label's
        /// width.
        fn label_beside(side: LabelPos, rankdir: RankDir) -> (Point, Point, f64) {
            let mut g = compound();
            node(&mut g, "a", 50.0, 100.0);
            node(&mut g, "b", 75.0, 200.0);
            let label = EdgeLabel {
                width: 60.0,
                height: 70.0,
                labelpos: side,
                ..EdgeLabel::default()
            };
            g.set_edge("a", "b", Some(label), None);
            layout(&mut g, Some(options(|options| options.rankdir = rankdir)));
            let label = g.edge("a", "b", None).expect("the edge");
            let place = Point::new(label.x.expect("placed"), label.y.expect("placed"));
            (place, label.points[1].clone(), label.width)
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_label_on_the_right_lies_its_offset_right_of_its_edge() {
            let (place, passing, width) = label_beside(LabelPos::Right, RankDir::TB);
            assert_eq!(width, 60.0, "the label's own width again");
            assert_eq!(place.x, passing.x + 30.0 + 10.0);
            assert_eq!(place.y, passing.y);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_label_beside_an_edge_across_the_ranks_keeps_its_width() {
            let (_, _, width) = label_beside(LabelPos::Right, RankDir::LR);
            assert_eq!(width, 60.0);
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: boundary. Oracle: reference.
        #[test]
        fn a_two_cycle_keeps_its_first_node_on_top() {
            let mut g = compound();
            node(&mut g, "a", 100.0, 100.0);
            node(&mut g, "b", 100.0, 100.0);
            let heavy = EdgeLabel {
                weight: 2,
                ..EdgeLabel::default()
            };
            g.set_edge("a", "b", Some(heavy), None);
            edge(&mut g, "b", "a");
            layout(&mut g, Some(options(|options| options.ranksep = 200.0)));
            assert_eq!(place(&g, "a"), (50.0, 50.0));
            assert_eq!(place(&g, "b"), (50.0, 100.0 + 200.0 + 50.0));
        }

        /// The points of the edge from `a` to `b`, each 100 by 100, laid
        /// out with ranks 200 apart and the edge's `minlen`.
        fn points_of_an_edge(minlen: i32) -> Vec<(f64, f64)> {
            let mut g = compound();
            node(&mut g, "a", 100.0, 100.0);
            node(&mut g, "b", 100.0, 100.0);
            let label = EdgeLabel {
                minlen,
                ..EdgeLabel::default()
            };
            g.set_edge("a", "b", Some(label), None);
            layout(&mut g, Some(options(|options| options.ranksep = 200.0)));
            let label = g.edge("a", "b", None).expect("the edge");
            label
                .points
                .iter()
                .map(|point| (point.x, point.y))
                .collect()
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn an_edge_ends_on_the_sides_of_its_nodes() {
            let points = points_of_an_edge(1);
            assert_eq!(points, [(50.0, 100.0), (50.0, 200.0), (50.0, 300.0)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn a_long_edge_ends_on_its_nodes_and_bends_at_each_rank() {
            let points = points_of_an_edge(2);
            let expected = [
                (50.0, 100.0),
                (50.0, 200.0),
                (50.0, 300.0),
                (50.0, 400.0),
                (50.0, 500.0),
            ];
            assert_eq!(points, expected);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn an_edge_without_a_bend_ends_on_the_sides_facing_each_other() {
            // A length of none, doubled for the labels' ranks, leaves the
            // edge between neighbouring ranks with no dummy node: no point
            // to end it by but its nodes' centres.
            let points = points_of_an_edge(0);
            assert_eq!(points, [(50.0, 100.0), (50.0, 200.0)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_node_in_a_cluster_is_placed() {
            let mut g = compound();
            node(&mut g, "a", 50.0, 50.0);
            g.set_parent("a", Some("sg1"));
            layout(&mut g, None);
            let (x, y) = place(&g, "a");
            assert!(x.is_finite() && y.is_finite());
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn the_drawings_size_is_its_nodes_extent() {
            let mut g = compound();
            node(&mut g, "a", 100.0, 50.0);
            layout(&mut g, None);
            let size = (g.graph_label().width, g.graph_label().height);
            assert_eq!(size, (100.0, 50.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_node_lies_inside_the_drawing_in_either_direction() {
            for rankdir in [RankDir::TB, RankDir::LR] {
                let mut g = compound();
                node(&mut g, "a", 100.0, 200.0);
                layout(&mut g, Some(options(|options| options.rankdir = rankdir)));
                assert_eq!(place(&g, "a"), (50.0, 100.0), "{rankdir:?}");
            }
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn a_clusters_members_share_a_rank_where_they_can() {
            let mut g = compound();
            for v in ["a", "b", "c", "d", "x", "y"] {
                node(&mut g, v, 50.0, 50.0);
            }
            g.set_path(&["a", "b", "c", "d"], Some(EdgeLabel::default()));
            let heavy = || EdgeLabel {
                weight: 100,
                ..EdgeLabel::default()
            };
            g.set_edge("a", "x", Some(heavy()), None);
            g.set_edge("y", "d", Some(heavy()), None);
            g.set_parent("x", Some("sg"));
            g.set_parent("y", Some("sg"));
            layout(&mut g, None);
            assert_eq!(place(&g, "x").1, place(&g, "y").1);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_cluster_holds_its_member_in_every_direction() {
            for rankdir in [RankDir::TB, RankDir::BT, RankDir::LR, RankDir::RL] {
                let mut g = compound();
                node(&mut g, "a", 50.0, 50.0);
                g.set_node("sg", Some(NodeLabel::default()));
                g.set_parent("a", Some("sg"));
                layout(&mut g, Some(options(|options| options.rankdir = rankdir)));
                let cluster = g.node("sg").expect("the cluster");
                assert!(cluster.width > 50.0 && cluster.height > 50.0, "{rankdir:?}");
                let (x, y) = place(&g, "sg");
                assert!(x > 25.0 && y > 25.0, "{rankdir:?}");
            }
        }

        /// A case of clusters: what it is, and how its graph is built.
        type ClusterCase = (&'static str, fn(&mut LayoutGraph));

        /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
        #[test]
        fn empty_and_childless_clusters_are_laid_out() {
            let cases: [ClusterCase; 5] = [
                ("an empty cluster alone", |g| {
                    g.set_node("empty", Some(NodeLabel::default()));
                    node(g, "a", 50.0, 30.0);
                    node(g, "b", 50.0, 30.0);
                    edge(g, "a", "b");
                }),
                ("an empty cluster in a cluster", |g| {
                    g.set_node("outer", Some(NodeLabel::default()));
                    g.set_node("inner", Some(NodeLabel::default()));
                    node(g, "a", 40.0, 30.0);
                    node(g, "b", 40.0, 30.0);
                    g.set_parent("inner", Some("outer"));
                    g.set_parent("a", Some("outer"));
                    edge(g, "a", "b");
                }),
                ("a cluster with no member and no edge", |g| {
                    g.set_node("dangling", Some(NodeLabel::default()));
                    node(g, "lone", 30.0, 20.0);
                }),
                ("an edge ending on a cluster", |g| {
                    g.set_node("cluster", Some(NodeLabel::default()));
                    node(g, "child", 40.0, 30.0);
                    node(g, "outside", 40.0, 30.0);
                    g.set_parent("child", Some("cluster"));
                    edge(g, "outside", "cluster");
                }),
                ("an edge between two clusters' members", |g| {
                    g.set_node("first", Some(NodeLabel::default()));
                    g.set_node("second", Some(NodeLabel::default()));
                    node(g, "a", 40.0, 30.0);
                    node(g, "b", 40.0, 30.0);
                    g.set_parent("a", Some("first"));
                    g.set_parent("b", Some("second"));
                    edge(g, "a", "b");
                }),
            ];
            for (case, build) in cases {
                let mut g = compound();
                build(&mut g);
                layout(&mut g, None);
                for v in g.nodes() {
                    let node = g.node(&v).expect("a node of the graph");
                    assert!(node.x.is_some() && node.y.is_some(), "{case}: {v} placed");
                }
            }
        }

        /// A graph that nests, orders and ranks: eight nodes, three of them
        /// in a cluster.
        fn nested() -> LayoutGraph {
            let mut g = compound();
            for v in ["a", "b", "c", "d", "e", "f", "g", "h"] {
                node(&mut g, v, 40.0, 30.0);
            }
            g.set_node("sg", Some(NodeLabel::default()));
            for v in ["c", "d", "e"] {
                g.set_parent(v, Some("sg"));
            }
            let edges = [
                ("a", "b"),
                ("a", "c"),
                ("b", "d"),
                ("c", "e"),
                ("d", "e"),
                ("e", "f"),
                ("f", "g"),
                ("f", "h"),
                ("g", "h"),
            ];
            for (v, w) in edges {
                edge(&mut g, v, w);
            }
            g
        }

        /// Verifies: REQ-DIAGRAM-43. Technique: scenario. Oracle: specification.
        #[test]
        fn the_same_graph_is_laid_out_the_same_each_time() {
            let snapshot = || {
                let mut g = nested();
                layout(&mut g, None);
                g.nodes()
                    .into_iter()
                    .map(|v| {
                        let node = g.node(&v).expect("a node of the graph");
                        (v, node.x, node.y)
                    })
                    .collect::<Vec<_>>()
            };
            let first = snapshot();
            for _ in 0..4 {
                assert_eq!(snapshot(), first);
            }
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: property. Oracle: specification.
        #[test]
        fn no_edge_has_two_equal_points_in_a_row() {
            let mut g = compound();
            for v in ["a", "b", "c"] {
                node(&mut g, v, 50.0, 50.0);
            }
            for (v, w) in [("a", "b"), ("a", "c"), ("b", "c")] {
                edge(&mut g, v, w);
            }
            layout(&mut g, None);
            for drawn in g.edges() {
                let label = g.edge_by_obj(&drawn).expect("the edge");
                for pair in label.points.windows(2) {
                    let apart = (pair[0].x - pair[1].x)
                        .abs()
                        .max((pair[0].y - pair[1].y).abs());
                    assert!(apart >= DEDUPE_EPSILON, "{drawn}: two points as one");
                }
            }
        }
    }

    mod steps {
        use super::{compound, place};
        use crate::layered::labels::{EdgeLabel, LabelPos, NodeLabel, Point, RankDir};
        use crate::layered::pipeline::{
            DEDUPE_EPSILON, dedupe_adjacent_edge_points, make_space_for_edge_labels,
            translate_graph,
        };

        /// An edge from `a` to `b` whose label of 60 by 70 lies on `side`,
        /// after room is made for it in `rankdir`: its label, and the rank
        /// spacing.
        fn room_made(side: LabelPos, rankdir: RankDir) -> (EdgeLabel, f64) {
            let mut g = compound();
            g.graph_label_mut().rankdir = rankdir;
            let label = EdgeLabel {
                width: 60.0,
                height: 70.0,
                labelpos: side,
                ..EdgeLabel::default()
            };
            g.set_edge("a", "b", Some(label), None);
            // An edge without a label is passed over.
            g.set_edge("c", "d", None, None);
            make_space_for_edge_labels(&mut g);
            let label = g.edge("a", "b", None).expect("the edge").clone();
            (label, g.graph_label().ranksep)
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn room_for_a_label_beside_its_edge_widens_it_down_the_ranks() {
            for rankdir in [RankDir::TB, RankDir::BT] {
                let (label, ranksep) = room_made(LabelPos::Right, rankdir);
                assert_eq!((label.width, label.height), (70.0, 70.0), "{rankdir:?}");
                assert_eq!((label.minlen, ranksep), (2, 25.0), "{rankdir:?}");
            }
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn room_for_a_label_beside_its_edge_heightens_it_across_the_ranks() {
            for rankdir in [RankDir::LR, RankDir::RL] {
                let (label, _) = room_made(LabelPos::Right, rankdir);
                assert_eq!((label.width, label.height), (60.0, 80.0), "{rankdir:?}");
            }
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn room_for_a_label_on_its_edge_leaves_its_size() {
            let (label, _) = room_made(LabelPos::Centre, RankDir::TB);
            assert_eq!((label.width, label.height, label.minlen), (60.0, 70.0, 2));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn points_that_meet_are_kept_once() {
            let mut g = compound();
            let label = EdgeLabel {
                points: vec![
                    Point::new(1.0, 1.0),
                    Point::new(1.0, 1.0 + DEDUPE_EPSILON / 2.0),
                    Point::new(1.0, 2.0),
                    Point::new(1.0, 2.0),
                    Point::new(1.0 + 2.0 * DEDUPE_EPSILON, 2.0),
                ],
                ..EdgeLabel::default()
            };
            g.set_edge("a", "b", Some(label), None);
            // An edge without a label is passed over.
            g.set_edge("c", "d", None, None);
            dedupe_adjacent_edge_points(&mut g);
            let points = &g.edge("a", "b", None).expect("the edge").points;
            let expected = [
                Point::new(1.0, 1.0),
                Point::new(1.0, 2.0),
                Point::new(1.0 + 2.0 * DEDUPE_EPSILON, 2.0),
            ];
            assert_eq!(points.as_slice(), expected.as_slice());
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn a_drawing_moves_to_its_margins_and_takes_them_into_its_size() {
            let mut g = compound();
            g.graph_label_mut().marginx = 5.0;
            g.graph_label_mut().marginy = 7.0;
            let placed = NodeLabel {
                width: 20.0,
                height: 10.0,
                x: Some(-40.0),
                y: Some(30.0),
                ..NodeLabel::default()
            };
            g.set_node("a", Some(placed));
            g.set_node("unplaced", Some(NodeLabel::default()));
            let label = EdgeLabel {
                width: 10.0,
                height: 4.0,
                x: Some(-20.0),
                y: Some(50.0),
                points: vec![Point::new(-40.0, 35.0)],
                ..EdgeLabel::default()
            };
            g.set_edge("a", "unplaced", Some(label), None);
            // A node and an edge without a label are passed over.
            g.set_edge("bare", "a", None, None);
            translate_graph(&mut g);
            assert_eq!(place(&g, "a"), (15.0, 12.0));
            let label = g.edge("a", "unplaced", None).expect("the edge");
            assert_eq!((label.x, label.y), (Some(35.0), Some(32.0)));
            assert_eq!(label.points, [Point::new(15.0, 17.0)]);
            let size = (g.graph_label().width, g.graph_label().height);
            assert_eq!(size, (35.0 + 10.0, 27.0 + 14.0));
            let unplaced = g.node("unplaced").expect("the node");
            assert_eq!((unplaced.x, unplaced.y), (None, None));
        }
    }
}
