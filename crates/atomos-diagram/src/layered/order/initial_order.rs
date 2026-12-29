// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/init_order.rs`; changed by atomos: onto
//! the typed working graph, the nested depth-first search a function of the
//! module (`walk`), and the rank's index checked (`usize::try_from`) in place
//! of a cast.
//!
//! The first order of each rank, before any crossing is removed: a
//! depth-first walk from the nodes of the lowest ranks, each node placed in
//! its rank when it is first reached, so that a node starts next to the
//! nodes it is joined to (Gansner, Koutsofios, North and Vo, "A Technique
//! for Drawing Directed Graphs", 1993). Only nodes that hold no others are
//! placed; a cluster is placed through its members.

use std::collections::BTreeSet;

use crate::layered::labels::LayoutGraph;

/// The nodes of `g` that hold no others in ranks, each rank in the order a
/// depth-first walk first reaches them, the walk started from each node in
/// turn by rank. A node without a rank is walked through but placed in no
/// rank.
pub(crate) fn init_order(g: &LayoutGraph) -> Vec<Vec<String>> {
    let mut visited = BTreeSet::new();
    let mut simple_nodes: Vec<String> = g
        .nodes()
        .into_iter()
        .filter(|v| g.children(Some(v)).is_empty())
        .collect();
    let max_rank = simple_nodes
        .iter()
        .filter_map(|v| g.node(v).and_then(|node| node.rank))
        .max()
        .unwrap_or(0);
    // Ranks are normalised to start at 0 before ordering; a negative top
    // rank leaves no layer.
    let mut layers: Vec<Vec<String>> = vec![Vec::new(); usize::try_from(max_rank + 1).unwrap_or(0)];
    simple_nodes.sort_by_key(|v| g.node(v).and_then(|node| node.rank).unwrap_or(0));
    for v in &simple_nodes {
        walk(g, v, &mut visited, &mut layers);
    }
    layers
}

/// Places `v` and then, depth first, every node it leads to that is not
/// yet visited.
fn walk(g: &LayoutGraph, v: &str, visited: &mut BTreeSet<String>, layers: &mut [Vec<String>]) {
    if !visited.insert(v.to_owned()) {
        return;
    }
    if let Some(layer) = g
        .node(v)
        .and_then(|node| node.rank)
        .and_then(|rank| usize::try_from(rank).ok())
        .and_then(|rank| layers.get_mut(rank))
    {
        layer.push(v.to_owned());
    }
    for w in g.successors(v).unwrap_or_default() {
        walk(g, &w, visited, layers);
    }
}

#[cfg(test)]
mod tests {
    use super::init_order;
    use crate::layered::labels::NodeLabel;
    use crate::layered::order::tests::{layout_graph, plain_edge, ranked};

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn each_rank_lists_its_nodes_in_the_order_the_walk_reaches_them() {
        let mut g = layout_graph();
        for (v, rank) in [("a", 0), ("b", 1), ("c", 2), ("d", 1), ("e", 2)] {
            g.set_node(v, Some(ranked(rank)));
        }
        plain_edge(&mut g, "a", "b");
        plain_edge(&mut g, "b", "c");
        plain_edge(&mut g, "a", "d");
        plain_edge(&mut g, "d", "e");
        plain_edge(&mut g, "d", "c");
        assert_eq!(init_order(&g), [vec!["a"], vec!["b", "d"], vec!["c", "e"]]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_cluster_is_placed_through_its_members_alone() {
        let mut g = crate::layered::order::tests::compound_graph(false);
        g.set_node("a", Some(ranked(0)));
        g.set_node("b", Some(ranked(0)));
        g.set_node("cluster", Some(NodeLabel::default()));
        g.set_parent("a", Some("cluster"));
        assert_eq!(init_order(&g), [vec!["a", "b"]]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_node_without_rank_or_with_a_negative_rank_lands_in_no_layer() {
        let mut g = layout_graph();
        g.set_node("unranked", Some(NodeLabel::default()));
        g.set_node("below", Some(ranked(-1)));
        g.set_node("a", Some(ranked(0)));
        plain_edge(&mut g, "unranked", "a");
        assert_eq!(init_order(&g), [vec!["a"]]);
        let mut negative = layout_graph();
        negative.set_node("below", Some(ranked(-2)));
        assert_eq!(init_order(&negative).len(), 0);
    }
}
