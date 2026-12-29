// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/util.rs`; changed by atomos: onto the typed
//! working graph, a dummy named by the graph's own count (`fresh_name`) in
//! place of the process's `unique_id` and its kind typed (`Dummy`),
//! `intersect_node` the rectangle alone (the diamond's and the ellipse's
//! outlines not taken), the empty ranks found in an ordered map of ranks in
//! place of an indexed vector, the rank factor's cast said with its reason, and
//! the test-only `successor_weights` and `predecessor_weights` not taken.
//!
//! The layout's shared helpers: dummy and border nodes added under names
//! of the graph's own making, the simplified and the non-compound views of
//! a graph the ranking reads, the point where an edge meets its node's
//! box, the nodes in a matrix of ranks and orders, and the ranks
//! normalised to start at 0 with the empty ranks between clusters' borders
//! taken out.

use std::collections::BTreeMap;

use super::intersect::intersect_rect;
use super::labels::{Dummy, EdgeLabel, LayoutGraph, NodeLabel, Point};
use crate::layered::graph::{Edge, Graph, GraphOptions};

/// Adds a dummy node of `kind` with `label` to `g`, named `prefix` where no
/// node has that name and otherwise by [`Graph::fresh_name`]: its name.
pub(crate) fn add_dummy_node(
    g: &mut LayoutGraph,
    kind: Dummy,
    mut label: NodeLabel,
    prefix: &str,
) -> String {
    let v = if g.has_node(prefix) {
        g.fresh_name(prefix)
    } else {
        prefix.to_owned()
    };
    label.dummy = Some(kind);
    g.set_node(v.clone(), Some(label));
    v
}

/// `g` with every set of edges between the same two nodes made one edge:
/// its weight the sum of theirs and its least length the greatest of
/// theirs. The nodes keep their labels.
pub(crate) fn simplify(g: &LayoutGraph) -> LayoutGraph {
    let mut simplified = Graph::new();
    for v in g.nodes() {
        simplified.set_node(v.clone(), g.node(&v).cloned());
    }
    for edge in g.edges() {
        let existing = simplified.edge(&edge.v, &edge.w, None);
        let weight = existing.map_or(0, |label: &EdgeLabel| label.weight);
        let minlen = existing.map_or(1, |label: &EdgeLabel| label.minlen);
        let (weight, minlen) = g.edge_by_obj(&edge).map_or((weight, minlen), |label| {
            (weight + label.weight, minlen.max(label.minlen))
        });
        let label = EdgeLabel {
            minlen,
            weight,
            ..EdgeLabel::default()
        };
        simplified.set_edge(edge.v, edge.w, Some(label), None);
    }
    simplified
}

/// `g` without its clusters: every node that holds no other, with its
/// label, and every edge. A cluster an edge ends at is kept as a node of
/// its own with an empty label, as graphlib's `setEdge` makes the nodes an
/// edge names, so that the ranking can give it a rank.
pub(crate) fn as_non_compound_graph(g: &LayoutGraph) -> LayoutGraph {
    let mut simplified = Graph::with_options(GraphOptions {
        multigraph: g.is_multigraph(),
        ..GraphOptions::default()
    });
    for v in g.nodes() {
        if g.is_compound() && !g.children(Some(&v)).is_empty() {
            continue;
        }
        simplified.set_node(v.clone(), g.node(&v).cloned());
    }
    for edge in g.edges() {
        for end in [&edge.v, &edge.w] {
            if !simplified.has_node(end) {
                simplified.set_node(end.clone(), Some(NodeLabel::default()));
            }
        }
        if let Some(label) = g.edge_by_obj(&edge) {
            let Edge { v, w, name } = edge;
            simplified.set_edge(v, w, Some(label.clone()), name.as_deref());
        }
    }
    simplified
}

/// Where the ray from the centre of `node`'s box towards `point` leaves
/// the box: the point an edge towards `point` meets the node at.
pub(crate) fn intersect_node(node: &NodeLabel, point: &Point) -> Point {
    let centre = Point::new(node.x.unwrap_or(0.0), node.y.unwrap_or(0.0));
    intersect_rect(&centre, node.width, node.height, point)
}

/// The nodes of `g` that have a rank, each at `[rank][order]`; a place no
/// node takes holds an empty name. No ranks where no node has a rank of 0
/// or more.
pub(crate) fn build_layer_matrix(g: &LayoutGraph) -> Vec<Vec<String>> {
    let Ok(highest) = usize::try_from(max_rank(g)) else {
        return Vec::new();
    };
    let mut layers: Vec<Vec<String>> = vec![Vec::new(); highest + 1];
    for v in g.nodes() {
        if let Some(node) = g.node(&v)
            && let Some(rank) = node.rank
            && let Ok(rank) = usize::try_from(rank)
            && let Some(layer) = layers.get_mut(rank)
        {
            let order = node.order.unwrap_or(0);
            if order >= layer.len() {
                layer.resize(order + 1, String::new());
            }
            layer[order] = v;
        }
    }
    layers
}

/// The highest rank of a node of `g`; -1 where no node has a rank.
pub(crate) fn max_rank(g: &LayoutGraph) -> i32 {
    g.nodes()
        .iter()
        .filter_map(|v| g.node(v).and_then(|node| node.rank))
        .max()
        .unwrap_or(-1)
}

/// Moves every rank of `g` by the same amount, so that the lowest is 0.
pub(crate) fn normalise_ranks(g: &mut LayoutGraph) {
    let lowest = g
        .nodes()
        .iter()
        .filter_map(|v| g.node(v).and_then(|node| node.rank))
        .min();
    if let Some(lowest) = lowest
        && lowest != 0
    {
        for v in g.nodes() {
            if let Some(node) = g.node_mut(&v)
                && let Some(rank) = &mut node.rank
            {
                *rank -= lowest;
            }
        }
    }
}

/// Takes out the ranks of `g` no node is on, but those at a multiple of
/// the nesting graph's rank factor from the lowest rank, which a
/// cluster's border may need; the ranks above each one taken out move
/// down by one. With the factor 1 -- every graph without clusters -- no
/// rank is taken out.
pub(crate) fn remove_empty_ranks(g: &mut LayoutGraph) {
    let mut layers: BTreeMap<i32, Vec<String>> = BTreeMap::new();
    for v in g.nodes() {
        if let Some(rank) = g.node(&v).and_then(|node| node.rank) {
            layers.entry(rank).or_default().push(v);
        }
    }
    let (Some(&lowest), Some(&highest)) = (layers.keys().next(), layers.keys().next_back()) else {
        return;
    };
    let factor = node_rank_factor(g);
    let mut delta = 0;
    for (position, rank) in (0_i32..).zip(lowest..=highest) {
        match layers.get(&rank) {
            None => {
                if factor > 0 && position % factor != 0 {
                    delta -= 1;
                }
            }
            Some(layer) => {
                if delta != 0 {
                    for v in layer {
                        // Each node of a layer has a label and a rank: the
                        // layers were made of such nodes alone.
                        g.node_mut(v)
                            .into_iter()
                            .for_each(|node| node.rank = node.rank.map(|rank| rank + delta));
                    }
                }
            }
        }
    }
}

/// The nesting graph's rank factor as a number of ranks: 1 where the
/// nesting graph has not set it, as dagre.js's `nestingGraph.run`, which
/// every layout runs, sets it to 1 at least.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the factor is a whole number of ranks, twice the clusters' depth and one, kept as a float as dagre keeps it"
)]
fn node_rank_factor(g: &LayoutGraph) -> i32 {
    g.graph_label()
        .node_rank_factor
        .map_or(1, |factor| factor as i32)
}

/// Adds a border node to `g` -- a side or the top or bottom of a cluster --
/// at `rank` and `order` where they are given: its name, `prefix` or one
/// made from it.
pub(crate) fn add_border_node(
    g: &mut LayoutGraph,
    prefix: &str,
    rank: Option<i32>,
    order: Option<usize>,
) -> String {
    let node = NodeLabel {
        rank,
        order,
        ..NodeLabel::default()
    };
    add_dummy_node(g, Dummy::Border, node, prefix)
}

#[cfg(test)]
mod tests {
    use crate::layered::graph::{Graph, GraphOptions};
    use crate::layered::labels::{EdgeLabel, GraphLabel, LayoutGraph, NodeLabel};

    /// A graph of the given options.
    fn graph(directed: bool, multigraph: bool, compound: bool) -> LayoutGraph {
        Graph::with_options(GraphOptions {
            directed,
            multigraph,
            compound,
        })
    }

    /// Sets node `v` with the given rank and order.
    fn ranked(g: &mut LayoutGraph, v: &str, rank: Option<i32>, order: Option<usize>) {
        let label = NodeLabel {
            rank,
            order,
            ..NodeLabel::default()
        };
        g.set_node(v, Some(label));
    }

    /// Sets the edge from `v` to `w` named `name` with the given weight and
    /// least length.
    fn weighted(
        g: &mut LayoutGraph,
        v: &str,
        w: &str,
        name: Option<&str>,
        weight: i32,
        minlen: i32,
    ) {
        let label = EdgeLabel {
            minlen,
            weight,
            ..EdgeLabel::default()
        };
        g.set_edge(v, w, Some(label), name);
    }

    /// Each node's rank, in the nodes' order.
    fn ranks(g: &LayoutGraph) -> Vec<Option<i32>> {
        g.nodes()
            .iter()
            .map(|v| g.node(v).and_then(|node| node.rank))
            .collect()
    }

    /// A graph whose nesting graph gave the rank factor `factor`.
    fn with_factor(factor: f64, compound: bool) -> LayoutGraph {
        let mut g = graph(true, false, compound);
        g.set_graph_label(GraphLabel {
            node_rank_factor: Some(factor),
            ..GraphLabel::default()
        });
        g
    }

    mod dummies {
        use super::graph;
        use crate::layered::labels::{Dummy, NodeLabel};
        use crate::layered::util::{add_border_node, add_dummy_node};

        /// Verifies: REQ-DIAGRAM-43. Technique: state transition. Oracle: specification.
        #[test]
        fn a_dummy_takes_its_prefix_while_no_node_has_it() {
            let mut g = graph(true, true, true);
            let first = add_dummy_node(&mut g, Dummy::Edge, NodeLabel::default(), "_d");
            let second = add_dummy_node(&mut g, Dummy::EdgeLabel, NodeLabel::default(), "_d");
            assert_eq!(first, "_d");
            assert_eq!(second, "_d0");
            assert_eq!(g.node("_d").and_then(|node| node.dummy), Some(Dummy::Edge));
            assert_eq!(
                g.node("_d0").and_then(|node| node.dummy),
                Some(Dummy::EdgeLabel)
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_border_node_is_a_dummy_at_its_rank_and_order() {
            let mut g = graph(true, true, true);
            let v = add_border_node(&mut g, "_bl", Some(2), Some(1));
            let node = g.node(&v).cloned().unwrap_or_default();
            assert_eq!(
                (v.as_str(), node.dummy, node.rank, node.order),
                ("_bl", Some(Dummy::Border), Some(2), Some(1))
            );
            assert_eq!((node.width, node.height), (0.0, 0.0));
        }
    }

    mod simplified {
        use super::{graph, ranked, weighted};
        use crate::layered::util::simplify;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn simplify_copies_a_graph_without_multiple_edges() {
            let mut g = graph(true, true, false);
            weighted(&mut g, "a", "b", None, 1, 1);
            let simple = simplify(&g);
            let label = simple.edge("a", "b", None).cloned().unwrap_or_default();
            assert_eq!((label.weight, label.minlen), (1, 1));
            assert_eq!(simple.edges().len(), 1);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn simplify_collapses_multiple_edges_into_one() {
            let mut g = graph(true, true, false);
            weighted(&mut g, "a", "b", None, 1, 1);
            weighted(&mut g, "a", "b", Some("multi"), 2, 2);
            let simple = simplify(&g);
            assert!(!simple.is_multigraph());
            let label = simple.edge("a", "b", None).cloned().unwrap_or_default();
            assert_eq!((label.weight, label.minlen), (3, 2));
            assert_eq!(simple.edges().len(), 1);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
        #[test]
        fn simplify_keeps_every_node_and_its_label() {
            let mut g = graph(true, true, false);
            ranked(&mut g, "a", Some(3), None);
            g.set_node("b", None);
            let simple = simplify(&g);
            assert_eq!(simple.nodes(), vec!["a", "b"]);
            assert_eq!(simple.node("a").and_then(|node| node.rank), Some(3));
            assert!(simple.node("b").is_none());
        }
    }

    mod non_compound {
        use super::{graph, ranked, weighted};
        use crate::layered::util::as_non_compound_graph;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_non_compound_graph_copies_every_node() {
            let mut g = graph(true, true, true);
            ranked(&mut g, "a", None, None);
            ranked(&mut g, "b", None, None);
            let flat = as_non_compound_graph(&g);
            assert!(flat.has_node("a") && flat.has_node("b"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_non_compound_graph_copies_every_edge() {
            let mut g = graph(true, true, true);
            weighted(&mut g, "a", "b", Some("x"), 1, 1);
            let flat = as_non_compound_graph(&g);
            assert!(flat.has_edge("a", "b", Some("x")));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_non_compound_graph_leaves_out_clusters() {
            let mut g = graph(true, true, true);
            ranked(&mut g, "a", None, None);
            g.set_parent("a", Some("sg1"));
            let flat = as_non_compound_graph(&g);
            assert!(!flat.is_compound());
            assert!(flat.has_node("a"));
            assert!(!flat.has_node("sg1"));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_cluster_an_edge_ends_at_is_kept_with_an_empty_label() {
            let mut g = graph(true, true, true);
            ranked(&mut g, "a", Some(4), None);
            ranked(&mut g, "b", None, None);
            g.set_parent("a", Some("sg1"));
            weighted(&mut g, "sg1", "b", None, 1, 1);
            let flat = as_non_compound_graph(&g);
            assert!(flat.has_edge("sg1", "b", None));
            assert_eq!(flat.node("sg1").map(|node| node.rank), Some(None));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
        #[test]
        fn an_edge_without_a_label_is_not_copied() {
            let mut g = graph(true, false, false);
            g.set_edge("a", "b", None, None);
            let flat = as_non_compound_graph(&g);
            assert!(flat.has_node("a") && flat.has_node("b"));
            assert!(!flat.has_edge("a", "b", None));
        }
    }

    mod intersections {
        use crate::layered::labels::{NodeLabel, Point};
        use crate::layered::util::intersect_node;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_edge_meets_its_node_on_the_side_towards_the_point() {
            let node = NodeLabel {
                x: Some(10.0),
                y: Some(20.0),
                width: 100.0,
                height: 40.0,
                ..NodeLabel::default()
            };
            assert_eq!(
                intersect_node(&node, &Point::new(10.0, -200.0)),
                Point::new(10.0, 0.0)
            );
            assert_eq!(
                intersect_node(&node, &Point::new(300.0, 20.0)),
                Point::new(60.0, 20.0)
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn a_node_without_a_place_is_taken_at_the_origin() {
            let node = NodeLabel {
                width: 10.0,
                height: 10.0,
                ..NodeLabel::default()
            };
            assert_eq!(
                intersect_node(&node, &Point::new(0.0, 100.0)),
                Point::new(0.0, 5.0)
            );
        }
    }

    mod layers {
        use super::{graph, ranked};
        use crate::layered::util::{build_layer_matrix, max_rank};

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_layer_matrix_holds_each_node_at_its_rank_and_order() {
            let mut g = graph(true, false, false);
            for (v, rank, order) in [
                ("a", 0, 0),
                ("b", 0, 1),
                ("c", 1, 0),
                ("d", 1, 1),
                ("e", 2, 0),
            ] {
                ranked(&mut g, v, Some(rank), Some(order));
            }
            assert_eq!(
                build_layer_matrix(&g),
                vec![vec!["a", "b"], vec!["c", "d"], vec!["e"]]
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_layer_matrix_of_two_ranks_has_two_layers() {
            let mut g = graph(true, false, false);
            for (v, rank, order) in [("a", 0, 0), ("b", 0, 1), ("c", 1, 0)] {
                ranked(&mut g, v, Some(rank), Some(order));
            }
            assert_eq!(build_layer_matrix(&g), vec![vec!["a", "b"], vec!["c"]]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn the_layer_matrix_leaves_out_unranked_nodes_and_gaps() {
            let mut g = graph(true, false, false);
            ranked(&mut g, "a", Some(0), Some(2));
            ranked(&mut g, "b", Some(-1), Some(0));
            ranked(&mut g, "c", None, Some(0));
            ranked(&mut g, "d", Some(1), None);
            assert_eq!(build_layer_matrix(&g), vec![vec!["", "", "a"], vec!["d"]]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn a_graph_without_ranks_has_no_layers() {
            let mut g = graph(true, false, false);
            ranked(&mut g, "a", None, None);
            assert_eq!(max_rank(&g), -1);
            assert_eq!(build_layer_matrix(&g), Vec::<Vec<String>>::new());
        }
    }

    mod normalised {
        use super::{graph, ranked, ranks};
        use crate::layered::labels::NodeLabel;
        use crate::layered::util::normalise_ranks;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn normalising_moves_the_lowest_rank_to_zero() {
            let mut g = graph(true, false, false);
            for (v, rank) in [("a", 3), ("b", 2), ("c", 4)] {
                ranked(&mut g, v, Some(rank), None);
            }
            normalise_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(1), Some(0), Some(2)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn normalising_raises_negative_ranks() {
            let mut g = graph(true, false, false);
            for (v, rank) in [("a", -3), ("b", -2)] {
                ranked(&mut g, v, Some(rank), None);
            }
            normalise_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(1)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn normalising_assigns_no_rank_to_a_cluster() {
            let mut g = graph(true, false, true);
            ranked(&mut g, "a", Some(0), None);
            g.set_node("sg", Some(NodeLabel::default()));
            g.set_parent("a", Some("sg"));
            normalise_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), None]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn normalising_leaves_ranks_from_zero_unchanged() {
            let mut g = graph(true, false, false);
            for (v, rank) in [("a", 0), ("b", 5)] {
                ranked(&mut g, v, Some(rank), None);
            }
            normalise_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(5)]);
        }
    }

    mod empty_ranks {
        use super::{graph, ranked, ranks, with_factor};
        use crate::layered::labels::NodeLabel;
        use crate::layered::util::remove_empty_ranks;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn empty_ranks_between_factors_of_two_are_taken_out() {
            let mut g = with_factor(2.0, false);
            ranked(&mut g, "a", Some(0), None);
            ranked(&mut g, "b", Some(4), None);
            remove_empty_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(2)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn empty_ranks_off_the_factor_of_four_are_taken_out() {
            let mut g = with_factor(4.0, false);
            ranked(&mut g, "a", Some(0), None);
            ranked(&mut g, "b", Some(4), None);
            remove_empty_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(1)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_empty_rank_at_the_factor_is_kept() {
            let mut g = with_factor(4.0, false);
            ranked(&mut g, "a", Some(0), None);
            ranked(&mut g, "b", Some(8), None);
            remove_empty_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(2)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_cluster_without_a_rank_keeps_none() {
            let mut g = with_factor(3.0, true);
            ranked(&mut g, "a", Some(0), None);
            ranked(&mut g, "b", Some(6), None);
            g.set_node("sg", Some(NodeLabel::default()));
            g.set_parent("a", Some("sg"));
            remove_empty_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(2), None]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn with_the_factor_one_no_rank_is_taken_out() {
            let mut g = graph(true, false, false);
            ranked(&mut g, "a", Some(0), None);
            ranked(&mut g, "b", Some(3), None);
            remove_empty_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(3)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn a_graph_without_ranks_is_left_as_it_is() {
            let mut g = with_factor(2.0, false);
            ranked(&mut g, "a", None, None);
            remove_empty_ranks(&mut g);
            assert_eq!(ranks(&g), vec![None]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn a_factor_of_zero_takes_out_no_rank() {
            let mut g = with_factor(0.0, false);
            ranked(&mut g, "a", Some(0), None);
            ranked(&mut g, "b", Some(2), None);
            remove_empty_ranks(&mut g);
            assert_eq!(ranks(&g), vec![Some(0), Some(2)]);
        }
    }
}
