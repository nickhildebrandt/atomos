// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/rank/mod.rs`; changed by atomos: the network
//! simplex alone onto the typed working graph, the tight-tree and longest-path
//! rankers (`Ranker`) not taken.
//!
//! Rank assignment: each node of an acyclic, connected graph given a rank
//! such that every edge spans at least its minimum length, the ranks
//! chosen by the network simplex method to keep the edges, weighed by their
//! weights, as short as they can be -- after Gansner, Koutsofios, North and
//! Vo, "A Technique for Drawing Directed Graphs" (1993).
//!
//! The graph is acyclic and connected here because cycle removal and the
//! nesting graph have run before. The ranks may start at any number,
//! negative ones included; the layout normalises them afterwards.

pub(crate) mod feasible_tree;
pub(crate) mod network_simplex;
pub(crate) mod util;

use crate::layered::labels::LayoutGraph;

/// Gives every node of `g` a rank by the network simplex method, which
/// starts from the longest path tightened into a feasible tree and
/// minimises the edges' weighted length.
pub(crate) fn rank(g: &mut LayoutGraph) {
    network_simplex::network_simplex(g);
}

#[cfg(test)]
mod tests {
    use super::rank;
    use crate::layered::labels::{EdgeLabel, LayoutGraph, NodeLabel};
    use crate::layered::util::normalise_ranks;

    /// A graph of nodes, each of size 10 by 10, and of edges with the
    /// default labels, joining each pair `edges` names.
    fn graph_of(nodes: &[&str], edges: &[(&str, &str)]) -> LayoutGraph {
        let mut g = LayoutGraph::new();
        for v in nodes {
            g.set_node(
                *v,
                Some(NodeLabel {
                    width: 10.0,
                    height: 10.0,
                    ..NodeLabel::default()
                }),
            );
        }
        for (v, w) in edges {
            g.set_edge(*v, *w, Some(EdgeLabel::default()), None);
        }
        g
    }

    /// Node `v`'s rank.
    fn rank_of(g: &LayoutGraph, v: &str) -> i32 {
        g.node(v)
            .and_then(|label| label.rank)
            .expect("a ranked node")
    }

    /// Ranks `g` and normalises the ranks to begin at 0.
    fn ranked(mut g: LayoutGraph) -> LayoutGraph {
        rank(&mut g);
        normalise_ranks(&mut g);
        g
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_single_node_is_ranked_zero() {
        let g = ranked(graph_of(&["a"], &[]));
        assert_eq!(rank_of(&g, "a"), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_chain_is_ranked_in_its_order() {
        let g = ranked(graph_of(&["a", "b", "c"], &[("a", "b"), ("b", "c")]));
        assert_eq!(
            [rank_of(&g, "a"), rank_of(&g, "b"), rank_of(&g, "c")],
            [0, 1, 2]
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn an_edge_is_kept_at_least_its_minimum_length() {
        let mut g = graph_of(&["a", "b"], &[]);
        g.set_edge(
            "a",
            "b",
            Some(EdgeLabel {
                minlen: 3,
                ..EdgeLabel::default()
            }),
            None,
        );
        let g = ranked(g);
        assert!(rank_of(&g, "b") - rank_of(&g, "a") >= 3);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn network_simplex_ranks_a_diamond_in_three_ranks() {
        let g = ranked(graph_of(
            &["a", "b", "c", "d"],
            &[("a", "b"), ("a", "c"), ("b", "d"), ("c", "d")],
        ));
        assert_eq!(["a", "b", "c", "d"].map(|v| rank_of(&g, v)), [0, 1, 1, 2]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn network_simplex_lengthens_only_the_edge_with_a_longer_minimum() {
        let mut g = graph_of(&["a", "b", "c", "d"], &[("a", "b"), ("a", "c"), ("b", "d")]);
        g.set_edge(
            "c",
            "d",
            Some(EdgeLabel {
                minlen: 2,
                ..EdgeLabel::default()
            }),
            None,
        );
        let g = ranked(g);
        assert_eq!(rank_of(&g, "a"), 0);
        assert!(rank_of(&g, "d") - rank_of(&g, "c") >= 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn network_simplex_ranks_the_gansner_example_as_the_paper_does() {
        let g = ranked(graph_of(
            &["a", "b", "c", "d", "e", "f", "g", "h"],
            &[
                ("a", "b"),
                ("b", "c"),
                ("c", "d"),
                ("d", "h"),
                ("a", "e"),
                ("e", "g"),
                ("g", "h"),
                ("a", "f"),
                ("f", "g"),
            ],
        ));
        assert_eq!(
            ["a", "b", "c", "d", "h", "e", "f", "g"].map(|v| rank_of(&g, v)),
            [0, 1, 2, 3, 4, 1, 1, 2]
        );
    }
}
