// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/rank/network_simplex.rs`; changed by atomos:
//! onto the typed working graph, its twelve `unwrap`s gone -- an entering edge
//! an `Option` that ends the loop, a missing weight read as nought --, the cut
//! values set in one pass over the postorder's children, and names in words.
//!
//! The network simplex method of ranking: the ranks that minimise the sum
//! of the edges' lengths, each weighed by its weight, under each edge's
//! minimum length -- after Gansner, Koutsofios, North and Vo, "A Technique
//! for Drawing Directed Graphs" (1993).
//!
//! It starts from the longest-path ranking and a feasible tree of tight
//! edges, numbers the tree by a depth-first walk (`low`, `lim`), and gives
//! each tree edge its cut value. While a tree edge has a negative cut
//! value, it leaves the tree, the non-tree edge of least slack across the
//! same cut enters it, and the numbering, the cut values and the ranks are
//! made again. The edges are read in their order throughout, so the same
//! graph is ranked the same way every time.

use std::collections::BTreeSet;

use crate::layered::graph::Edge;
use crate::layered::labels::LayoutGraph;
use crate::layered::rank::feasible_tree::{
    SpanningTree, TreeEdgeLabel, TreeNodeLabel, feasible_tree,
};
use crate::layered::rank::util::{longest_path, slack};
use crate::layered::util::simplify;

/// Ranks every node of `g`, an acyclic and connected graph whose edges
/// carry their minimum lengths and weights, by the network simplex method.
/// The ranks may begin anywhere; the layout normalises them later.
pub(crate) fn network_simplex(g: &mut LayoutGraph) {
    // Each set of edges between two nodes taken as one: their weights
    // summed, the greatest of their minimum lengths.
    let mut simple = simplify(g);
    longest_path(&mut simple);
    let mut tree = feasible_tree(&mut simple);
    init_low_lim_values(&mut tree, None);
    init_cut_values(&mut tree, &simple);
    while let Some(leave) = leave_edge(&tree)
        && let Some(enter) = enter_edge(&tree, &simple, &leave)
    {
        exchange_edges(&mut tree, &mut simple, &leave, &enter);
    }
    for v in g.nodes() {
        let rank = simple.node(&v).map(|label| label.rank);
        g.node_mut(&v)
            .zip(rank)
            .into_iter()
            .for_each(|(label, rank)| label.rank = rank);
    }
}

/// Gives every edge of `tree` its cut value in `g`, from the leaves in.
fn init_cut_values(tree: &mut SpanningTree, g: &LayoutGraph) {
    // Every node but the root, which the walk ends with, and its parent:
    // the numbering does not change while the cut values are given.
    let children: Vec<(String, String)> = postorder(tree, &tree.nodes())
        .into_iter()
        .filter_map(|v| {
            let parent = tree.node(&v).and_then(|label| label.parent.clone());
            parent.map(|parent| (v, parent))
        })
        .collect();
    for (child, parent) in &children {
        let cut_value = calc_cut_value(tree, g, child, parent);
        // The tree is undirected: the edge is found from either end.
        tree.edge_mut(child, parent, None)
            .into_iter()
            .for_each(|edge| edge.cutvalue = Some(cut_value));
    }
}

/// The cut value of the tree edge between `child` and its `parent`: the
/// weight of `g`'s edges across the cut that edge makes, those in its
/// direction counted and those against it taken away, from the cut values
/// already known of `child`'s other tree edges.
fn calc_cut_value(tree: &SpanningTree, g: &LayoutGraph, child: &str, parent: &str) -> i32 {
    // A tree edge is an edge of `g`, one way or the other.
    let (child_is_tail, weight) = match g.edge(child, parent, None) {
        Some(label) => (true, label.weight),
        None => (
            false,
            g.edge(parent, child, None).map_or(0, |label| label.weight),
        ),
    };
    let mut cut_value = weight;
    for edge in g.node_edges(child, None).unwrap_or_default() {
        let is_out_edge = edge.v == child;
        let other = if is_out_edge { &edge.w } else { &edge.v };
        if other == parent {
            continue;
        }
        let points_to_head = is_out_edge == child_is_tail;
        let other_weight = g.edge_by_obj(&edge).map_or(1, |label| label.weight);
        if points_to_head {
            cut_value += other_weight;
        } else {
            cut_value -= other_weight;
        }
        if tree.has_edge(child, other, None) {
            let other_cut_value = tree
                .edge(child, other, None)
                .and_then(|label| label.cutvalue)
                .unwrap_or(0);
            if points_to_head {
                cut_value -= other_cut_value;
            } else {
                cut_value += other_cut_value;
            }
        }
    }
    cut_value
}

/// Numbers `tree` by a depth-first walk from `root`, or from its first
/// node where none is given: each node's `low`, `lim` and parent.
fn init_low_lim_values(tree: &mut SpanningTree, root: Option<&str>) {
    // An empty tree is walked from a node it lacks, which numbers nothing.
    let root = root
        .map(str::to_owned)
        .or_else(|| tree.nodes().into_iter().next())
        .unwrap_or_default();
    assign_low_lim(tree, &mut BTreeSet::new(), 1, &root, None);
}

/// Numbers `v` and the nodes below it from `next_lim`, `parent` above it,
/// and returns the next number free.
fn assign_low_lim(
    tree: &mut SpanningTree,
    visited: &mut BTreeSet<String>,
    next_lim: i32,
    v: &str,
    parent: Option<&str>,
) -> i32 {
    let low = next_lim;
    let mut lim = next_lim;
    visited.insert(v.to_owned());
    for w in tree.neighbours(v).unwrap_or_default() {
        if !visited.contains(&w) {
            lim = assign_low_lim(tree, visited, lim, &w, Some(v));
        }
    }
    tree.node_mut(v).into_iter().for_each(|label| {
        label.low = Some(low);
        label.lim = Some(lim);
        label.parent = parent.map(str::to_owned);
    });
    lim + 1
}

/// The first tree edge with a negative cut value: the one to leave the
/// tree; none where the ranking is optimal.
fn leave_edge(tree: &SpanningTree) -> Option<Edge> {
    tree.edges().into_iter().find(|edge| {
        tree.edge_by_obj(edge)
            .and_then(|label| label.cutvalue)
            .is_some_and(|cut_value| cut_value < 0)
    })
}

/// The edge of `g` to enter the tree in `edge`'s place: of the edges from
/// the head's side of the cut `edge` makes to the tail's side, the one of
/// least slack, the first of them in `g`'s order. None only where `tree`
/// is not numbered, which [`init_low_lim_values`] does before every call.
fn enter_edge(tree: &SpanningTree, g: &LayoutGraph, edge: &Edge) -> Option<Edge> {
    // The tail and head of the edge as `g` directs it.
    let (v, w) = if g.has_edge(&edge.v, &edge.w, None) {
        (&edge.v, &edge.w)
    } else {
        (&edge.w, &edge.v)
    };
    let v_label = tree.node(v)?;
    let w_label = tree.node(w)?;
    // Where the root lies in the tail's component, the head's side is the
    // one below the cut.
    let (tail_label, flip) = if v_label.lim? > w_label.lim? {
        (w_label, true)
    } else {
        (v_label, false)
    };
    g.edges()
        .into_iter()
        .filter(|candidate| {
            tree.node(&candidate.v)
                .zip(tree.node(&candidate.w))
                .is_some_and(|(tail, head)| {
                    flip == is_descendant(tail, tail_label)
                        && flip != is_descendant(head, tail_label)
                })
        })
        .min_by_key(|candidate| slack(g, candidate))
}

/// Whether the node `label` numbers lies below the one `root` numbers, by
/// their numbering.
fn is_descendant(label: &TreeNodeLabel, root: &TreeNodeLabel) -> bool {
    root.low
        .zip(root.lim)
        .zip(label.lim)
        .is_some_and(|((low, lim), at)| low <= at && at <= lim)
}

/// Takes `leave` out of the tree and `enter` into it, and numbers the
/// tree, gives its cut values and ranks `g` again.
fn exchange_edges(tree: &mut SpanningTree, g: &mut LayoutGraph, leave: &Edge, enter: &Edge) {
    tree.remove_edge(&leave.v, &leave.w, None);
    tree.set_edge(
        enter.v.as_str(),
        enter.w.as_str(),
        Some(TreeEdgeLabel::default()),
        None,
    );
    init_low_lim_values(tree, None);
    init_cut_values(tree, g);
    update_ranks(tree, g);
}

/// Ranks every node of `g` from its parent in `tree`, from the root down:
/// one minimum length below or above it, as their edge in `g` points.
fn update_ranks(tree: &SpanningTree, g: &mut LayoutGraph) {
    let root = tree
        .nodes()
        .into_iter()
        .find(|v| tree.node(v).is_none_or(|label| label.parent.is_none()));
    let order = root.map_or_else(Vec::new, |root| preorder(tree, &root));
    // Below the root, every node of the tree has its parent, ranked before
    // it in the preorder.
    let below = order.iter().skip(1).filter_map(|v| {
        let parent = tree.node(v).and_then(|label| label.parent.clone());
        parent.map(|parent| (v, parent))
    });
    for (v, parent) in below {
        let (minlen, flipped) = match g.edge(v, &parent, None) {
            Some(label) => (label.minlen, false),
            None => (
                g.edge(&parent, v, None).map_or(1, |label| label.minlen),
                true,
            ),
        };
        let rank = g
            .node(&parent)
            .and_then(|label| label.rank)
            .map(|parent_rank| {
                if flipped {
                    parent_rank + minlen
                } else {
                    parent_rank - minlen
                }
            });
        g.node_mut(v)
            .zip(rank)
            .into_iter()
            .for_each(|(label, rank)| label.rank = Some(rank));
    }
}

/// The nodes of the undirected `tree` reachable from `root`, each before
/// the nodes below it.
fn preorder(tree: &SpanningTree, root: &str) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    walk(tree, root, &mut visited, &mut order, Visit::Before);
    order
}

/// Every node of the undirected `tree`, walked from each of `roots` in
/// turn, each after the nodes below it.
fn postorder(tree: &SpanningTree, roots: &[String]) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    for root in roots {
        walk(tree, root, &mut visited, &mut order, Visit::After);
    }
    order
}

/// When a walk takes down a node: before or after the nodes below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visit {
    Before,
    After,
}

/// Walks `tree` depth first from `v` over the nodes not yet `visited`,
/// writing each into `order` as `visit` says.
fn walk(
    tree: &SpanningTree,
    v: &str,
    visited: &mut BTreeSet<String>,
    order: &mut Vec<String>,
    visit: Visit,
) {
    if !visited.insert(v.to_owned()) {
        return;
    }
    if visit == Visit::Before {
        order.push(v.to_owned());
    }
    for w in tree.neighbours(v).unwrap_or_default() {
        walk(tree, &w, visited, order, visit);
    }
    if visit == Visit::After {
        order.push(v.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        calc_cut_value, enter_edge, exchange_edges, init_cut_values, init_low_lim_values,
        leave_edge, network_simplex, update_ranks,
    };
    use crate::layered::graph::{Edge, Graph, GraphOptions};
    use crate::layered::labels::{EdgeLabel, LayoutGraph, NodeLabel};
    use crate::layered::rank::feasible_tree::{SpanningTree, TreeEdgeLabel, TreeNodeLabel};
    use crate::layered::rank::util::longest_path;
    use crate::layered::util::normalise_ranks;

    /// Ranks `g` by the network simplex method and normalises its ranks.
    fn ns(g: &mut LayoutGraph) {
        network_simplex(g);
        normalise_ranks(g);
    }

    /// The ends of `edge` in order, as an undirected edge is compared.
    fn undirected_edge(edge: &Edge) -> (String, String) {
        (
            edge.v.clone().min(edge.w.clone()),
            edge.v.clone().max(edge.w.clone()),
        )
    }

    /// An empty directed multigraph.
    fn new_graph() -> LayoutGraph {
        LayoutGraph::with_options(GraphOptions {
            directed: true,
            multigraph: true,
            compound: false,
        })
    }

    /// An empty undirected tree.
    fn new_tree() -> SpanningTree {
        SpanningTree::with_options(GraphOptions {
            directed: false,
            multigraph: false,
            compound: false,
        })
    }

    /// Sets the edge from `v` to `w` named `name` in `g` with `label`, each
    /// end `g` lacks set first with its label type's default.
    fn add_edge<N: Default, E, G>(
        g: &mut Graph<N, E, G>,
        v: &str,
        w: &str,
        label: E,
        name: Option<&str>,
    ) {
        for end in [v, w] {
            if !g.has_node(end) {
                g.set_node(end, Some(N::default()));
            }
        }
        g.set_edge(v, w, Some(label), name);
    }

    /// Sets an edge labelled with its label type's default between each two
    /// nodes of `nodes` that follow each other, as [`add_edge`] does.
    fn add_path<N: Default, E: Default, G>(g: &mut Graph<N, E, G>, nodes: &[&str]) {
        for (v, w) in nodes.iter().zip(nodes.iter().skip(1)) {
            add_edge(g, v, w, E::default(), None);
        }
    }

    /// The example graph of Gansner et al.
    fn gansner_graph() -> LayoutGraph {
        let mut g = LayoutGraph::new();
        add_path(&mut g, &["a", "b", "c", "d", "h"]);
        add_path(&mut g, &["a", "e", "g", "h"]);
        add_path(&mut g, &["a", "f", "g"]);
        g
    }

    /// The feasible tree of the example graph of Gansner et al.
    fn gansner_tree() -> SpanningTree {
        let mut t = new_tree();
        add_path(&mut t, &["a", "b", "c", "d", "h", "g", "e"]);
        add_edge(&mut t, "g", "f", TreeEdgeLabel::default(), None);
        t
    }

    /// The cut value of the edge between `child` and its parent in `t`.
    fn cut_value_of(t: &SpanningTree, g: &LayoutGraph, child: &str) -> i32 {
        let parent = t
            .node(child)
            .and_then(|label| label.parent.clone())
            .expect("a child with a parent");
        calc_cut_value(t, g, child, &parent)
    }

    // -----------------------------------------------------------------------
    // Main ranking tests
    // -----------------------------------------------------------------------

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn ranks_a_single_node_at_zero() {
        let mut g = new_graph();
        g.set_node("a", Some(NodeLabel::default()));
        ns(&mut g);
        assert_eq!(g.node("a").unwrap().rank, Some(0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn ranks_two_joined_nodes_one_apart() {
        let mut g = new_graph();
        add_edge(&mut g, "a", "b", EdgeLabel::default(), None);
        ns(&mut g);
        assert_eq!(g.node("a").unwrap().rank, Some(0));
        assert_eq!(g.node("b").unwrap().rank, Some(1));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn ranks_a_diamond_in_three_ranks() {
        let mut g = new_graph();
        add_path(&mut g, &["a", "b", "d"]);
        add_path(&mut g, &["a", "c", "d"]);
        ns(&mut g);
        assert_eq!(g.node("a").unwrap().rank, Some(0));
        assert_eq!(g.node("b").unwrap().rank, Some(1));
        assert_eq!(g.node("c").unwrap().rank, Some(1));
        assert_eq!(g.node("d").unwrap().rank, Some(2));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn keeps_each_edge_at_its_minimum_length() {
        let mut g = new_graph();
        add_path(&mut g, &["a", "b", "d"]);
        add_edge(&mut g, "a", "c", EdgeLabel::default(), None);
        add_edge(
            &mut g,
            "c",
            "d",
            EdgeLabel {
                minlen: 2,
                weight: 1,
                ..Default::default()
            },
            None,
        );
        ns(&mut g);
        assert_eq!(g.node("a").unwrap().rank, Some(0));
        assert_eq!(g.node("b").unwrap().rank, Some(2));
        assert_eq!(g.node("c").unwrap().rank, Some(1));
        assert_eq!(g.node("d").unwrap().rank, Some(3));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn ranks_the_gansner_example_as_the_paper_does() {
        let mut g = gansner_graph();
        ns(&mut g);
        assert_eq!(g.node("a").unwrap().rank, Some(0));
        assert_eq!(g.node("b").unwrap().rank, Some(1));
        assert_eq!(g.node("c").unwrap().rank, Some(2));
        assert_eq!(g.node("d").unwrap().rank, Some(3));
        assert_eq!(g.node("h").unwrap().rank, Some(4));
        assert_eq!(g.node("e").unwrap().rank, Some(1));
        assert_eq!(g.node("f").unwrap().rank, Some(1));
        assert_eq!(g.node("g").unwrap().rank, Some(2));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn ranks_parallel_edges_by_their_longest_minimum() {
        let mut g = new_graph();
        add_path(&mut g, &["a", "b", "c", "d"]);
        add_edge(
            &mut g,
            "a",
            "e",
            EdgeLabel {
                weight: 2,
                minlen: 1,
                ..Default::default()
            },
            None,
        );
        add_edge(&mut g, "e", "d", EdgeLabel::default(), None);
        add_edge(
            &mut g,
            "b",
            "c",
            EdgeLabel {
                weight: 1,
                minlen: 2,
                ..Default::default()
            },
            Some("multi"),
        );
        ns(&mut g);
        assert_eq!(g.node("a").unwrap().rank, Some(0));
        assert_eq!(g.node("b").unwrap().rank, Some(1));
        // b -> c has minlen = 1 and minlen = 2, so it should be 2 ranks apart
        assert_eq!(g.node("c").unwrap().rank, Some(3));
        assert_eq!(g.node("d").unwrap().rank, Some(4));
        assert_eq!(g.node("e").unwrap().rank, Some(1));
    }

    // -----------------------------------------------------------------------
    // leaveEdge
    // -----------------------------------------------------------------------

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn no_edge_leaves_a_tree_without_a_negative_cut_value() {
        let mut tree = SpanningTree::with_options(GraphOptions {
            directed: false,
            multigraph: false,
            compound: false,
        });
        tree.set_edge("a", "b", Some(TreeEdgeLabel { cutvalue: Some(1) }), None);
        tree.set_edge("b", "c", Some(TreeEdgeLabel { cutvalue: Some(1) }), None);
        assert!(leave_edge(&tree).is_none());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_edge_with_a_negative_cut_value_leaves_the_tree() {
        let mut tree = SpanningTree::with_options(GraphOptions {
            directed: false,
            multigraph: false,
            compound: false,
        });
        tree.set_edge("a", "b", Some(TreeEdgeLabel { cutvalue: Some(1) }), None);
        tree.set_edge("b", "c", Some(TreeEdgeLabel { cutvalue: Some(-1) }), None);
        let edge = leave_edge(&tree).unwrap();
        assert_eq!(undirected_edge(&edge), ("b".to_string(), "c".to_string()));
    }

    // -----------------------------------------------------------------------
    // enterEdge
    // -----------------------------------------------------------------------

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_entering_edge_runs_from_the_head_to_the_tail_component() {
        let mut g = new_graph();
        g.set_node(
            "a".to_string(),
            Some(NodeLabel {
                rank: Some(0),
                ..Default::default()
            }),
        );
        g.set_node(
            "b".to_string(),
            Some(NodeLabel {
                rank: Some(2),
                ..Default::default()
            }),
        );
        g.set_node(
            "c".to_string(),
            Some(NodeLabel {
                rank: Some(3),
                ..Default::default()
            }),
        );
        add_path(&mut g, &["a", "b", "c"]);
        add_edge(&mut g, "a", "c", EdgeLabel::default(), None);

        let mut t = new_tree();
        add_path(&mut t, &["b", "c", "a"]);
        init_low_lim_values(&mut t, Some("c"));

        let f = enter_edge(&t, &g, &Edge::new("b", "c")).expect("an entering edge");
        assert_eq!(undirected_edge(&f), ("a".to_string(), "b".to_string()));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_entering_edge_is_found_with_the_root_in_the_tail_component() {
        let mut g = new_graph();
        g.set_node(
            "a".to_string(),
            Some(NodeLabel {
                rank: Some(0),
                ..Default::default()
            }),
        );
        g.set_node(
            "b".to_string(),
            Some(NodeLabel {
                rank: Some(2),
                ..Default::default()
            }),
        );
        g.set_node(
            "c".to_string(),
            Some(NodeLabel {
                rank: Some(3),
                ..Default::default()
            }),
        );
        add_path(&mut g, &["a", "b", "c"]);
        add_edge(&mut g, "a", "c", EdgeLabel::default(), None);

        let mut t = new_tree();
        add_path(&mut t, &["b", "c", "a"]);
        init_low_lim_values(&mut t, Some("b"));

        let f = enter_edge(&t, &g, &Edge::new("b", "c")).expect("an entering edge");
        assert_eq!(undirected_edge(&f), ("a".to_string(), "b".to_string()));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_entering_edge_is_the_one_of_least_slack() {
        let mut g = new_graph();
        g.set_node(
            "a".to_string(),
            Some(NodeLabel {
                rank: Some(0),
                ..Default::default()
            }),
        );
        g.set_node(
            "b".to_string(),
            Some(NodeLabel {
                rank: Some(1),
                ..Default::default()
            }),
        );
        g.set_node(
            "c".to_string(),
            Some(NodeLabel {
                rank: Some(3),
                ..Default::default()
            }),
        );
        g.set_node(
            "d".to_string(),
            Some(NodeLabel {
                rank: Some(4),
                ..Default::default()
            }),
        );
        add_edge(&mut g, "a", "d", EdgeLabel::default(), None);
        add_path(&mut g, &["a", "c", "d"]);
        add_edge(&mut g, "b", "c", EdgeLabel::default(), None);

        let mut t = new_tree();
        add_path(&mut t, &["c", "d", "a", "b"]);
        init_low_lim_values(&mut t, Some("a"));

        let f = enter_edge(&t, &g, &Edge::new("c", "d")).expect("an entering edge");
        assert_eq!(undirected_edge(&f), ("b".to_string(), "c".to_string()));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn the_gansner_example_enters_an_edge_from_a_rooted_at_a() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        longest_path(&mut g);
        init_low_lim_values(&mut t, Some("a"));

        let f = enter_edge(&t, &g, &Edge::new("g", "h")).expect("an entering edge");
        let (ev, ew) = undirected_edge(&f);
        assert_eq!(ev, "a");
        assert!(ew == "e" || ew == "f");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn the_gansner_example_enters_an_edge_from_a_rooted_at_e() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        longest_path(&mut g);
        init_low_lim_values(&mut t, Some("e"));

        let f = enter_edge(&t, &g, &Edge::new("g", "h")).expect("an entering edge");
        let (ev, ew) = undirected_edge(&f);
        assert_eq!(ev, "a");
        assert!(ew == "e" || ew == "f");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn the_gansner_example_enters_an_edge_from_a_for_the_reversed_edge_rooted_at_a() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        longest_path(&mut g);
        init_low_lim_values(&mut t, Some("a"));

        let f = enter_edge(&t, &g, &Edge::new("h", "g")).expect("an entering edge");
        let (ev, ew) = undirected_edge(&f);
        assert_eq!(ev, "a");
        assert!(ew == "e" || ew == "f");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn the_gansner_example_enters_an_edge_from_a_for_the_reversed_edge_rooted_at_e() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        longest_path(&mut g);
        init_low_lim_values(&mut t, Some("e"));

        let f = enter_edge(&t, &g, &Edge::new("h", "g")).expect("an entering edge");
        let (ev, ew) = undirected_edge(&f);
        assert_eq!(ev, "a");
        assert!(ew == "e" || ew == "f");
    }

    // -----------------------------------------------------------------------
    // initLowLimValues
    // -----------------------------------------------------------------------

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn the_numbering_gives_every_node_its_low_lim_and_parent() {
        let mut g = SpanningTree::with_options(GraphOptions {
            directed: true,
            multigraph: false,
            compound: false,
        });
        for n in &["a", "b", "c", "d", "e"] {
            g.set_node(n.to_string(), Some(TreeNodeLabel::default()));
        }
        // setPath(["a","b","a","c","d","c","e"]) builds edges a-b, b-a, a-c, c-d, d-c, c-e
        // In the JS test this is a directed graph with edges:
        // a->b, b->a, a->c, c->d, d->c, c->e
        // Effectively this creates an undirected-like structure:
        //   a -- b, a -- c, c -- d, c -- e
        add_path(&mut g, &["a", "b", "a", "c", "d", "c", "e"]);

        init_low_lim_values(&mut g, Some("a"));

        let node_a = g.node("a").unwrap();
        let node_b = g.node("b").unwrap();
        let node_c = g.node("c").unwrap();
        let node_d = g.node("d").unwrap();
        let node_e = g.node("e").unwrap();

        // All lim values should be a permutation of 1..=5
        let mut lims: Vec<i32> = vec![
            node_a.lim.unwrap(),
            node_b.lim.unwrap(),
            node_c.lim.unwrap(),
            node_d.lim.unwrap(),
            node_e.lim.unwrap(),
        ];
        lims.sort_unstable();
        assert_eq!(lims, vec![1, 2, 3, 4, 5]);

        // Root "a" has low=1, lim=5
        assert_eq!(node_a.low, Some(1));
        assert_eq!(node_a.lim, Some(5));

        // node_b.parent == "a", node_b.lim < node_a.lim
        assert_eq!(node_b.parent.as_deref(), Some("a"));
        assert!(node_b.lim.unwrap() < node_a.lim.unwrap());

        // node_c.parent == "a", node_c.lim < node_a.lim, node_c.lim != node_b.lim
        assert_eq!(node_c.parent.as_deref(), Some("a"));
        assert!(node_c.lim.unwrap() < node_a.lim.unwrap());
        assert_ne!(node_c.lim, node_b.lim);

        // node_d.parent == "c", node_d.lim < node_c.lim
        assert_eq!(node_d.parent.as_deref(), Some("c"));
        assert!(node_d.lim.unwrap() < node_c.lim.unwrap());

        // node_e.parent == "c", node_e.lim < node_c.lim, node_e.lim != node_d.lim
        assert_eq!(node_e.parent.as_deref(), Some("c"));
        assert!(node_e.lim.unwrap() < node_c.lim.unwrap());
        assert_ne!(node_e.lim, node_d.lim);
    }

    // -----------------------------------------------------------------------
    // exchangeEdges
    // -----------------------------------------------------------------------

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn an_exchange_gives_new_cut_values_and_numbers() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        longest_path(&mut g);
        init_low_lim_values(&mut t, None);
        init_cut_values(&mut t, &g);

        exchange_edges(&mut t, &mut g, &Edge::new("g", "h"), &Edge::new("a", "e"));

        // Check new cut values
        assert_eq!(t.edge("a", "b", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("b", "c", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("c", "d", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("d", "h", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("a", "e", None).unwrap().cutvalue, Some(1));
        assert_eq!(t.edge("e", "g", None).unwrap().cutvalue, Some(1));
        assert_eq!(t.edge("g", "f", None).unwrap().cutvalue, Some(0));

        // Ensure lim numbers look right
        let mut lims: Vec<i32> = t
            .nodes()
            .iter()
            .map(|v| t.node(v).unwrap().lim.unwrap())
            .collect();
        lims.sort_unstable();
        assert_eq!(lims, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn an_exchange_ranks_the_graph_again() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        longest_path(&mut g);
        init_low_lim_values(&mut t, None);
        init_cut_values(&mut t, &g);

        exchange_edges(&mut t, &mut g, &Edge::new("g", "h"), &Edge::new("a", "e"));
        normalise_ranks(&mut g);

        assert_eq!(g.node("a").unwrap().rank, Some(0));
        assert_eq!(g.node("b").unwrap().rank, Some(1));
        assert_eq!(g.node("c").unwrap().rank, Some(2));
        assert_eq!(g.node("d").unwrap().rank, Some(3));
        assert_eq!(g.node("e").unwrap().rank, Some(1));
        assert_eq!(g.node("f").unwrap().rank, Some(1));
        assert_eq!(g.node("g").unwrap().rank, Some(2));
        assert_eq!(g.node("h").unwrap().rank, Some(4));
    }

    // -----------------------------------------------------------------------
    // calcCutValue
    // -----------------------------------------------------------------------

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_of_a_two_node_tree_from_child_to_parent_is_its_weight() {
        let mut g = new_graph();
        add_path(&mut g, &["c", "p"]);

        let mut t = new_tree();
        add_path(&mut t, &["p", "c"]);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_of_a_two_node_tree_from_parent_to_child_is_its_weight() {
        let mut g = new_graph();
        add_path(&mut g, &["p", "c"]);

        let mut t = new_tree();
        add_path(&mut t, &["p", "c"]);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_with_a_grandchild_in_line_adds_its_cut_value() {
        let mut g = new_graph();
        add_path(&mut g, &["gc", "c", "p"]);

        let mut t = new_tree();
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "p", "c", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 3);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_with_the_parent_edge_reversed_is_negative() {
        let mut g = new_graph();
        add_edge(&mut g, "p", "c", EdgeLabel::default(), None);
        add_edge(&mut g, "gc", "c", EdgeLabel::default(), None);

        let mut t = new_tree();
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "p", "c", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), -1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_with_both_edges_out_of_the_child_is_negative() {
        let mut g = new_graph();
        add_edge(&mut g, "c", "p", EdgeLabel::default(), None);
        add_edge(&mut g, "c", "gc", EdgeLabel::default(), None);

        let mut t = new_tree();
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "p", "c", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), -1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_down_a_reversed_line_adds_the_grandchild() {
        let mut g = new_graph();
        add_path(&mut g, &["p", "c", "gc"]);

        let mut t = new_tree();
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "p", "c", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 3);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_counts_a_non_tree_edge_into_the_child_against_it() {
        let mut g = new_graph();
        add_edge(
            &mut g,
            "o",
            "c",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );
        add_path(&mut g, &["gc", "c", "p", "o"]);

        let mut t = new_tree();
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_path(&mut t, &["c", "p", "o"]);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), -4);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_counts_a_non_tree_edge_out_of_the_child_for_it() {
        let mut g = new_graph();
        add_edge(
            &mut g,
            "c",
            "o",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );
        add_path(&mut g, &["gc", "c", "p", "o"]);

        let mut t = new_tree();
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_path(&mut t, &["c", "p", "o"]);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 10);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_counts_an_edge_into_the_child_from_above_against_it() {
        let mut g = new_graph();
        add_edge(
            &mut g,
            "o",
            "c",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );
        add_path(&mut g, &["o", "gc", "c", "p"]);

        let mut t = new_tree();
        add_edge(&mut t, "o", "gc", TreeEdgeLabel::default(), None);
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "c", "p", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), -4);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_counts_an_edge_from_the_child_upwards_for_it() {
        let mut g = new_graph();
        add_edge(
            &mut g,
            "c",
            "o",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );
        add_path(&mut g, &["o", "gc", "c", "p"]);

        let mut t = new_tree();
        add_edge(&mut t, "o", "gc", TreeEdgeLabel::default(), None);
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "c", "p", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 10);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_under_a_reversed_parent_counts_an_edge_into_the_child_for_it() {
        let mut g = new_graph();
        add_edge(&mut g, "gc", "c", EdgeLabel::default(), None);
        add_edge(&mut g, "p", "c", EdgeLabel::default(), None);
        add_edge(&mut g, "p", "o", EdgeLabel::default(), None);
        add_edge(
            &mut g,
            "o",
            "c",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );

        let mut t = new_tree();
        add_edge(&mut t, "o", "gc", TreeEdgeLabel::default(), None);
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "c", "p", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 6);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_under_a_reversed_parent_counts_an_edge_out_of_the_child_against_it() {
        let mut g = new_graph();
        add_edge(&mut g, "gc", "c", EdgeLabel::default(), None);
        add_edge(&mut g, "p", "c", EdgeLabel::default(), None);
        add_edge(&mut g, "p", "o", EdgeLabel::default(), None);
        add_edge(
            &mut g,
            "c",
            "o",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );

        let mut t = new_tree();
        add_edge(&mut t, "o", "gc", TreeEdgeLabel::default(), None);
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "c", "p", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), -8);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_from_above_under_a_reversed_parent_counts_an_edge_into_the_child_for_it() {
        let mut g = new_graph();
        add_edge(
            &mut g,
            "o",
            "c",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );
        add_path(&mut g, &["o", "gc", "c"]);
        add_edge(&mut g, "p", "c", EdgeLabel::default(), None);

        let mut t = new_tree();
        add_edge(&mut t, "o", "gc", TreeEdgeLabel::default(), None);
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "c", "p", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), 6);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_cut_value_from_above_under_a_reversed_parent_counts_an_edge_out_against_it() {
        let mut g = new_graph();
        add_edge(
            &mut g,
            "c",
            "o",
            EdgeLabel {
                weight: 7,
                minlen: 1,
                ..Default::default()
            },
            None,
        );
        add_path(&mut g, &["o", "gc", "c"]);
        add_edge(&mut g, "p", "c", EdgeLabel::default(), None);

        let mut t = new_tree();
        add_edge(&mut t, "o", "gc", TreeEdgeLabel::default(), None);
        add_edge(&mut t, "gc", "c", TreeEdgeLabel { cutvalue: Some(3) }, None);
        add_edge(&mut t, "c", "p", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("p"));

        assert_eq!(cut_value_of(&t, &g, "c"), -8);
    }

    // -----------------------------------------------------------------------
    // initCutValues
    // -----------------------------------------------------------------------

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn the_gansner_example_tree_has_the_papers_cut_values() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        longest_path(&mut g);
        init_low_lim_values(&mut t, None);
        init_cut_values(&mut t, &g);

        assert_eq!(t.edge("a", "b", None).unwrap().cutvalue, Some(3));
        assert_eq!(t.edge("b", "c", None).unwrap().cutvalue, Some(3));
        assert_eq!(t.edge("c", "d", None).unwrap().cutvalue, Some(3));
        assert_eq!(t.edge("d", "h", None).unwrap().cutvalue, Some(3));
        assert_eq!(t.edge("g", "h", None).unwrap().cutvalue, Some(-1));
        assert_eq!(t.edge("e", "g", None).unwrap().cutvalue, Some(0));
        assert_eq!(t.edge("f", "g", None).unwrap().cutvalue, Some(0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn the_exchanged_gansner_example_tree_has_the_papers_cut_values() {
        let mut g = gansner_graph();
        let mut t = gansner_tree();
        t.remove_edge("g", "h", None);
        add_edge(&mut t, "a", "e", TreeEdgeLabel::default(), None);
        longest_path(&mut g);
        init_low_lim_values(&mut t, None);
        init_cut_values(&mut t, &g);

        assert_eq!(t.edge("a", "b", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("b", "c", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("c", "d", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("d", "h", None).unwrap().cutvalue, Some(2));
        assert_eq!(t.edge("a", "e", None).unwrap().cutvalue, Some(1));
        assert_eq!(t.edge("e", "g", None).unwrap().cutvalue, Some(1));
        assert_eq!(t.edge("f", "g", None).unwrap().cutvalue, Some(0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
    #[test]
    fn a_child_at_an_edges_tail_is_ranked_one_minimum_above_its_parent() {
        let mut g = new_graph();
        g.set_node(
            "b".to_string(),
            Some(NodeLabel {
                rank: Some(5),
                ..Default::default()
            }),
        );
        add_edge(
            &mut g,
            "a",
            "b",
            EdgeLabel {
                minlen: 2,
                weight: 1,
                ..Default::default()
            },
            None,
        );
        let mut t = new_tree();
        add_edge(&mut t, "a", "b", TreeEdgeLabel::default(), None);
        init_low_lim_values(&mut t, Some("b"));
        update_ranks(&t, &mut g);
        assert_eq!(g.node("a").unwrap().rank, Some(3));
        assert_eq!(g.node("b").unwrap().rank, Some(5));
    }
}
