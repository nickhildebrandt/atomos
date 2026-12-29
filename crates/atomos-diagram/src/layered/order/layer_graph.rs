// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/build_layer_graph.rs`; changed by atomos:
//! onto the typed working graph, the root's name made from the graph's own node
//! count in place of the process's `unique_id` and kept in the typed label's
//! `root` in place of a `String` label, the rank's index checked
//! (`usize::try_from`), and two `unwrap`s gone.
//!
//! The graph of one rank as a sweep orders it: the rank's nodes under their
//! clusters, as in the whole graph, the nodes at the top under a root of
//! its own, and the edges that join them to the rank swept from -- the rank
//! above on the way down, the one below on the way up -- each edge from that
//! rank's node to this rank's, the weights of the edges between one pair
//! added. The neighbours in the swept rank are in it too, without their
//! clusters, so that each node's barycentre can be read from their places.

use crate::layered::graph::GraphOptions;
use crate::layered::labels::{EdgeLabel, LayoutGraph, NodeLabel};

/// Which rank a sweep orders a rank by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relationship {
    /// The rank above, through the edges that enter this rank: the sweep
    /// down.
    InEdges,
    /// The rank below, through the edges that leave this rank: the sweep
    /// up.
    OutEdges,
}

/// The layer graph of `rank` in `g`, made of `nodes_with_rank` -- the nodes
/// of `g` with that rank or whose clusters span it -- and their edges in
/// `relationship`'s direction. A cluster's node carries, for this rank, the
/// border nodes of its two sides alone.
pub(crate) fn build_layer_graph(
    g: &LayoutGraph,
    rank: i32,
    relationship: Relationship,
    nodes_with_rank: &[String],
) -> LayoutGraph {
    let root = create_root_node(g);
    let mut result = LayoutGraph::with_options(GraphOptions {
        directed: true,
        multigraph: false,
        compound: true,
    });
    result.graph_label_mut().root = Some(root.clone());
    for v in nodes_with_rank {
        let Some(node) = g.node(v) else {
            continue;
        };
        let spans_rank = matches!(
            (node.min_rank, node.max_rank),
            (Some(min_rank), Some(max_rank)) if min_rank <= rank && rank <= max_rank
        );
        if node.rank != Some(rank) && !spans_rank {
            continue;
        }
        result.set_node(v.clone(), Some(node.clone()));
        let parent = g.parent(v).unwrap_or(&root).to_owned();
        result.set_parent(v, Some(&parent));
        let edges = match relationship {
            Relationship::InEdges => g.in_edges(v, None),
            Relationship::OutEdges => g.out_edges(v, None),
        }
        .unwrap_or_default();
        for edge in &edges {
            // The node in the swept rank; the edge runs from it to `v`.
            let u = if edge.v == *v { &edge.w } else { &edge.v };
            if !result.has_node(u) {
                result.set_node(u.clone(), g.node(u).cloned());
            }
            let existing_weight = result.edge(u, v, None).map_or(0, |label| label.weight);
            let edge_weight = g.edge_by_obj(edge).map_or(1, |label| label.weight);
            let label = EdgeLabel {
                weight: edge_weight + existing_weight,
                ..EdgeLabel::default()
            };
            result.set_edge(u.clone(), v.clone(), Some(label), None);
        }
        // A cluster's sides are lists indexed by rank, an empty name a rank
        // the cluster has no border node at.
        if node.min_rank.is_some() {
            let border = |sides: &[String]| {
                usize::try_from(rank)
                    .ok()
                    .and_then(|place| sides.get(place))
                    .filter(|name| !name.is_empty())
                    .cloned()
            };
            let updated = NodeLabel {
                border_left: border(&node.border_left).into_iter().collect(),
                border_right: border(&node.border_right).into_iter().collect(),
                ..NodeLabel::default()
            };
            result.set_node(v.clone(), Some(updated));
        }
    }
    result
}

/// The root of layer graph `layer_graph`, which holds its nodes at the
/// top.
pub(crate) fn get_root(layer_graph: &LayoutGraph) -> String {
    layer_graph.graph_label().root.clone().unwrap_or_default()
}

/// A name for a layer graph's root that no node of `g` has.
fn create_root_node(g: &LayoutGraph) -> String {
    // Of the node count and one more names, at least one is no node's, so
    // a free one is always found; the default is never taken.
    (0..=g.node_count())
        .map(|count| format!("_root{count}"))
        .find(|v| !g.has_node(v))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{EdgeLabel, LayoutGraph, NodeLabel, Relationship, build_layer_graph, get_root};
    use crate::layered::order::tests::{compound_graph, ranked, strings, weighted_edge};

    /// Nodes a and b of rank 1, c of rank 2 and d of rank 3.
    fn four_ranked_nodes() -> LayoutGraph {
        let mut g = compound_graph(true);
        for (v, rank) in [("a", 1), ("b", 1), ("c", 2), ("d", 3)] {
            g.set_node(v, Some(ranked(rank)));
        }
        g
    }

    /// The four nodes with the edges a-c of weight 2, b-c of 3, c-d of 4.
    fn weighted_chain() -> LayoutGraph {
        let mut g = four_ranked_nodes();
        weighted_edge(&mut g, "a", "c", 2);
        weighted_edge(&mut g, "b", "c", 3);
        weighted_edge(&mut g, "c", "d", 4);
        g
    }

    fn weight(layer_graph: &LayoutGraph, v: &str, w: &str) -> i32 {
        layer_graph.edge(v, w, None).unwrap().weight
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_rank_nodes_hang_under_the_layer_graph_root() {
        let layer_graph = build_layer_graph(
            &four_ranked_nodes(),
            1,
            Relationship::InEdges,
            &strings(&["a", "b"]),
        );
        let root = get_root(&layer_graph);
        assert!(layer_graph.has_node(&root));
        assert_eq!(layer_graph.children(Some(&root)), ["a", "b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn each_rank_gets_its_own_nodes() {
        let g = four_ranked_nodes();
        let first = build_layer_graph(&g, 1, Relationship::InEdges, &strings(&["a", "b"]));
        assert!(first.has_node("a") && first.has_node("b"));
        assert!(build_layer_graph(&g, 2, Relationship::InEdges, &strings(&["c"])).has_node("c"));
        assert!(build_layer_graph(&g, 3, Relationship::InEdges, &strings(&["d"])).has_node("d"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_sweep_down_takes_the_edges_into_the_rank() {
        let g = weighted_chain();
        assert_eq!(
            build_layer_graph(&g, 1, Relationship::InEdges, &strings(&["a", "b"]))
                .edges()
                .len(),
            0
        );
        let second = build_layer_graph(&g, 2, Relationship::InEdges, &strings(&["c"]));
        assert_eq!(second.edges().len(), 2);
        assert_eq!(
            (weight(&second, "a", "c"), weight(&second, "b", "c")),
            (2, 3)
        );
        let third = build_layer_graph(&g, 3, Relationship::InEdges, &strings(&["d"]));
        assert_eq!(third.edges().len(), 1);
        assert_eq!(weight(&third, "c", "d"), 4);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_sweep_up_takes_the_edges_out_of_the_rank_turned_towards_it() {
        let g = weighted_chain();
        let first = build_layer_graph(&g, 1, Relationship::OutEdges, &strings(&["a", "b"]));
        assert_eq!(first.edges().len(), 2);
        assert_eq!((weight(&first, "c", "a"), weight(&first, "c", "b")), (2, 3));
        let second = build_layer_graph(&g, 2, Relationship::OutEdges, &strings(&["c"]));
        assert_eq!(second.edges().len(), 1);
        assert_eq!(weight(&second, "d", "c"), 4);
        assert_eq!(
            build_layer_graph(&g, 3, Relationship::OutEdges, &strings(&["d"]))
                .edges()
                .len(),
            0
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn several_edges_between_two_nodes_become_one_of_their_summed_weight() {
        let mut g = compound_graph(true);
        g.set_node("a", Some(ranked(1)));
        g.set_node("b", Some(ranked(2)));
        weighted_edge(&mut g, "a", "b", 2);
        g.set_edge(
            "a",
            "b",
            Some(EdgeLabel {
                weight: 3,
                ..EdgeLabel::default()
            }),
            Some("multi"),
        );
        let layer_graph = build_layer_graph(&g, 2, Relationship::InEdges, &strings(&["b"]));
        assert_eq!(weight(&layer_graph, "a", "b"), 5);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_clusters_of_the_rank_keep_their_members() {
        let mut g = compound_graph(true);
        for v in ["a", "b", "c"] {
            g.set_node(v, Some(ranked(0)));
        }
        g.set_node(
            "sg",
            Some(NodeLabel {
                min_rank: Some(0),
                max_rank: Some(0),
                border_left: strings(&["bl"]),
                border_right: strings(&["br"]),
                ..NodeLabel::default()
            }),
        );
        g.set_parent("a", Some("sg"));
        g.set_parent("b", Some("sg"));
        let layer_graph = build_layer_graph(
            &g,
            0,
            Relationship::InEdges,
            &strings(&["a", "b", "c", "sg"]),
        );
        let root = get_root(&layer_graph);
        assert_eq!(layer_graph.children(Some(&root)), ["c", "sg"]);
        assert_eq!(layer_graph.parent("a"), Some("sg"));
        assert_eq!(layer_graph.parent("b"), Some("sg"));
        let cluster = layer_graph.node("sg").unwrap();
        assert_eq!(
            (cluster.border_left.clone(), cluster.border_right.clone()),
            (strings(&["bl"]), strings(&["br"]))
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_cluster_keeps_only_the_border_nodes_of_the_rank() {
        let mut g = compound_graph(true);
        g.set_node(
            "sg",
            Some(NodeLabel {
                min_rank: Some(0),
                max_rank: Some(2),
                border_left: strings(&["bl0", "", "bl2"]),
                border_right: strings(&["br0"]),
                ..NodeLabel::default()
            }),
        );
        let middle = build_layer_graph(&g, 1, Relationship::InEdges, &strings(&["sg"]));
        let cluster = middle.node("sg").unwrap();
        assert_eq!(
            (cluster.border_left.len(), cluster.border_right.len()),
            (0, 0)
        );
        let last = build_layer_graph(&g, 2, Relationship::InEdges, &strings(&["sg"]));
        assert_eq!(last.node("sg").unwrap().border_left, ["bl2"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn nodes_of_other_ranks_and_unknown_nodes_are_left_out() {
        let mut g = four_ranked_nodes();
        g.set_node(
            "spanning",
            Some(NodeLabel {
                min_rank: Some(2),
                max_rank: Some(3),
                ..NodeLabel::default()
            }),
        );
        let layer_graph = build_layer_graph(
            &g,
            1,
            Relationship::InEdges,
            &strings(&["a", "c", "spanning", "unknown"]),
        );
        assert!(layer_graph.has_node("a"));
        assert!(!layer_graph.has_node("c"));
        assert!(!layer_graph.has_node("spanning"));
        assert!(!layer_graph.has_node("unknown"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn the_root_takes_a_name_no_node_has() {
        let mut g = four_ranked_nodes();
        g.set_node("_root0", Some(ranked(1)));
        let layer_graph = build_layer_graph(&g, 1, Relationship::InEdges, &strings(&["a"]));
        assert_eq!(get_root(&layer_graph), "_root1");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_neighbour_without_a_label_joins_without_one() {
        let mut g = compound_graph(true);
        g.set_node("b", Some(ranked(1)));
        g.set_edge("a", "b", Some(EdgeLabel::default()), None);
        let layer_graph = build_layer_graph(&g, 1, Relationship::InEdges, &strings(&["b"]));
        assert!(layer_graph.has_node("a"));
        assert!(layer_graph.node("a").is_none());
    }
}
