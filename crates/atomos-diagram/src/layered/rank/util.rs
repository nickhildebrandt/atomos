// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/rank/util.rs`; changed by atomos: onto the
//! typed working graph, the nested search a function of the module (`place`),
//! the slack by zipping the two ranks, and an edge's label by `edge_by_obj`.
//!
//! The two measures network simplex starts from: the longest-path ranking,
//! which places each node as low as its edges allow, and an edge's slack,
//! how much longer it is than its minimum length.

use std::collections::BTreeSet;

use crate::layered::graph::Edge;
use crate::layered::labels::LayoutGraph;

/// Gives every node of the acyclic graph `g` a rank by the longest path:
/// each node one minimum length above the highest of the nodes its edges
/// enter, the sinks at rank 0 and everything else at negative ranks.
///
/// The ranking is quick and leaves the lower ranks wide and edges longer
/// than they need be; it is where network simplex starts.
pub(crate) fn longest_path(g: &mut LayoutGraph) {
    let mut visited = BTreeSet::new();
    for v in g.sources() {
        place(g, &v, &mut visited);
    }
}

/// Node `v`'s longest-path rank, placing every node below it first.
fn place(g: &mut LayoutGraph, v: &str, visited: &mut BTreeSet<String>) -> i32 {
    if !visited.insert(v.to_owned()) {
        // Placed already on another path: every visited node has its rank.
        return g.node(v).and_then(|label| label.rank).unwrap_or(0);
    }
    let lowest = g
        .out_edges(v, None)
        .unwrap_or_default()
        .iter()
        .map(|edge| {
            let minlen = g.edge_by_obj(edge).map_or(1, |label| label.minlen);
            place(g, &edge.w, visited) - minlen
        })
        .min();
    let rank = lowest.unwrap_or(0);
    g.node_mut(v)
        .into_iter()
        .for_each(|label| label.rank = Some(rank));
    rank
}

/// The slack of `edge` in `g`: the rank of its head less the rank of its
/// tail less its minimum length -- 0 for an edge as short as it may be,
/// and 0 too where an end has no rank yet, as an edge not yet placed is
/// taken to be taut.
pub(crate) fn slack(g: &LayoutGraph, edge: &Edge) -> i32 {
    let rank = |v: &str| g.node(v).and_then(|label| label.rank);
    let minlen = g.edge_by_obj(edge).map_or(1, |label| label.minlen);
    rank(&edge.w)
        .zip(rank(&edge.v))
        .map_or(0, |(head, tail)| head - tail - minlen)
}

#[cfg(test)]
mod tests {
    use super::{longest_path, slack};
    use crate::layered::graph::Edge;
    use crate::layered::labels::{EdgeLabel, LayoutGraph, NodeLabel};

    /// A graph of the edges `edges`, each of minimum length `minlen`.
    fn chain(edges: &[(&str, &str)], minlen: i32) -> LayoutGraph {
        let mut g = LayoutGraph::new();
        for (v, w) in edges {
            g.set_node(*v, Some(NodeLabel::default()));
            g.set_node(*w, Some(NodeLabel::default()));
            g.set_edge(
                *v,
                *w,
                Some(EdgeLabel {
                    minlen,
                    ..EdgeLabel::default()
                }),
                None,
            );
        }
        g
    }

    fn rank_of(g: &LayoutGraph, v: &str) -> Option<i32> {
        g.node(v).and_then(|label| label.rank)
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn longest_path_places_each_node_one_minimum_above_its_highest_successor() {
        let mut g = chain(&[("a", "b"), ("b", "c"), ("a", "c")], 2);
        longest_path(&mut g);
        assert_eq!(
            [rank_of(&g, "a"), rank_of(&g, "b"), rank_of(&g, "c")],
            [Some(-4), Some(-2), Some(0)]
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn slack_is_how_much_longer_an_edge_is_than_its_minimum() {
        let mut g = chain(&[("a", "b")], 1);
        for (v, rank) in [("a", 0), ("b", 3)] {
            g.node_mut(v)
                .into_iter()
                .for_each(|label| label.rank = Some(rank));
        }
        assert_eq!(slack(&g, &Edge::new("a", "b")), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
    #[test]
    fn slack_of_an_edge_with_an_unranked_end_is_zero() {
        let g = chain(&[("a", "b")], 1);
        assert_eq!(slack(&g, &Edge::new("a", "b")), 0);
    }
}
