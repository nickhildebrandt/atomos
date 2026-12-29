// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/rank/feasible_tree.rs`; changed by atomos: onto
//! the typed working graph, the spanning tree's type named (`SpanningTree`),
//! the nested search a function of the module (`grow`), the edge of least slack
//! by `min_by_key`, the first such edge as before, and the loop ended by `while
//! let`.
//!
//! The feasible tree: a spanning tree of tight edges -- edges exactly as
//! long as their minimum length -- found by moving the ranks of the tree
//! grown so far until the edge of least slack that leaves it is tight,
//! as Gansner, Koutsofios, North and Vo's network simplex method begins.

use crate::layered::graph::{Edge, Graph, GraphOptions};
use crate::layered::labels::LayoutGraph;
use crate::layered::rank::util::slack;

/// A node of the spanning tree with its numbering by a depth-first walk,
/// which tells in constant time whether one node lies below another.
#[derive(Debug, Clone, Default)]
pub(crate) struct TreeNodeLabel {
    /// The least `lim` of the nodes below it, itself included.
    pub(crate) low: Option<i32>,
    /// Its place in the walk's post-order, from 1.
    pub(crate) lim: Option<i32>,
    /// The node above it in the walk; none for the root.
    pub(crate) parent: Option<String>,
}

/// An edge of the spanning tree with its cut value: the weight of the
/// graph's edges from the tail's side of the cut the tree edge makes to
/// the head's side, less those the other way.
#[derive(Debug, Clone, Default)]
pub(crate) struct TreeEdgeLabel {
    /// The cut value, once it is computed.
    pub(crate) cutvalue: Option<i32>,
}

/// The spanning tree the network simplex method starts from.
pub(crate) type SpanningTree = Graph<TreeNodeLabel, TreeEdgeLabel>;

/// A spanning tree of tight edges of `g`, an acyclic and connected graph
/// whose nodes are ranked so that every edge spans its minimum length at
/// least; the ranks of `g` are moved so that each edge of the tree is
/// tight. The tree is undirected, and grows from `g`'s first node; an
/// empty graph gives an empty tree.
pub(crate) fn feasible_tree(g: &mut LayoutGraph) -> SpanningTree {
    let mut tree = SpanningTree::with_options(GraphOptions {
        directed: false,
        multigraph: false,
        compound: false,
    });
    let Some(start) = g.nodes().into_iter().next() else {
        return tree;
    };
    let size = g.node_count();
    tree.set_node(start, Some(TreeNodeLabel::default()));
    // A graph that is not connected stops growing at its first component.
    while tight_tree(&mut tree, g) < size
        && let Some(edge) = least_slack_edge(&tree, g)
    {
        let delta = if tree.has_node(&edge.v) {
            slack(g, &edge)
        } else {
            -slack(g, &edge)
        };
        shift_ranks(&tree, g, delta);
    }
    tree
}

/// Grows `tree` by every tight edge of `g` reachable from it, and returns
/// how many nodes it then has.
fn tight_tree(tree: &mut SpanningTree, g: &LayoutGraph) -> usize {
    for v in tree.nodes() {
        grow(tree, g, &v);
    }
    tree.node_count()
}

/// Adds to `tree` each node joined to `v` by a tight edge, and the nodes
/// tight to those, depth first.
fn grow(tree: &mut SpanningTree, g: &LayoutGraph, v: &str) {
    for edge in g.node_edges(v, None).unwrap_or_default() {
        let w = if v == edge.v { &edge.w } else { &edge.v };
        if !tree.has_node(w) && slack(g, &edge) == 0 {
            tree.set_node(w.as_str(), Some(TreeNodeLabel::default()));
            tree.set_edge(v, w.as_str(), Some(TreeEdgeLabel::default()), None);
            grow(tree, g, w);
        }
    }
}

/// The edge of `g` of least slack with one end in `tree` and the other
/// outside it, the first of them in `g`'s order.
fn least_slack_edge(tree: &SpanningTree, g: &LayoutGraph) -> Option<Edge> {
    g.edges()
        .into_iter()
        .filter(|edge| tree.has_node(&edge.v) != tree.has_node(&edge.w))
        .min_by_key(|edge| slack(g, edge))
}

/// Moves the rank of every node of `tree` in `g` by `delta`.
fn shift_ranks(tree: &SpanningTree, g: &mut LayoutGraph, delta: i32) {
    for v in tree.nodes() {
        // Each node of the tree was ranked before it joined it.
        g.node_mut(&v)
            .into_iter()
            .for_each(|label| label.rank = label.rank.map(|rank| rank + delta));
    }
}

#[cfg(test)]
mod tests {
    use super::{SpanningTree, feasible_tree};
    use crate::layered::labels::{EdgeLabel, LayoutGraph, NodeLabel};

    /// A graph of nodes ranked as `ranks` says and of edges of minimum
    /// length 1.
    fn ranked(ranks: &[(&str, i32)], edges: &[(&str, &str)]) -> LayoutGraph {
        let mut g = LayoutGraph::new();
        for (v, rank) in ranks {
            g.set_node(
                *v,
                Some(NodeLabel {
                    rank: Some(*rank),
                    ..NodeLabel::default()
                }),
            );
        }
        for (v, w) in edges {
            g.set_edge(*v, *w, Some(EdgeLabel::default()), None);
        }
        g
    }

    fn rank_of(g: &LayoutGraph, v: &str) -> i32 {
        g.node(v)
            .and_then(|label| label.rank)
            .expect("a ranked node")
    }

    fn neighbours(tree: &SpanningTree, v: &str) -> Vec<String> {
        let mut neighbours = tree.neighbours(v).unwrap_or_default();
        neighbours.sort();
        neighbours
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn feasible_tree_of_a_trivial_graph_is_its_one_edge() {
        let mut g = ranked(&[("a", 0), ("b", 1)], &[("a", "b")]);
        let tree = feasible_tree(&mut g);
        assert_eq!(rank_of(&g, "b"), rank_of(&g, "a") + 1);
        assert_eq!(neighbours(&tree, "a"), ["b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn feasible_tree_shortens_slack_by_pulling_a_node_up() {
        let mut g = ranked(
            &[("a", 0), ("b", 1), ("c", 2), ("d", 2)],
            &[("a", "b"), ("b", "c"), ("a", "d")],
        );
        let tree = feasible_tree(&mut g);
        assert_eq!(rank_of(&g, "b"), rank_of(&g, "a") + 1);
        assert_eq!(rank_of(&g, "c"), rank_of(&g, "b") + 1);
        assert_eq!(rank_of(&g, "d"), rank_of(&g, "a") + 1);
        assert_eq!(neighbours(&tree, "a"), ["b", "d"]);
        assert_eq!(neighbours(&tree, "b"), ["a", "c"]);
        assert_eq!(neighbours(&tree, "c"), ["b"]);
        assert_eq!(neighbours(&tree, "d"), ["a"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn feasible_tree_shortens_slack_by_pulling_a_node_down() {
        let mut g = ranked(&[("a", 2), ("b", 0), ("c", 2)], &[("b", "a"), ("b", "c")]);
        let tree = feasible_tree(&mut g);
        assert_eq!(rank_of(&g, "a"), rank_of(&g, "b") + 1);
        assert_eq!(rank_of(&g, "c"), rank_of(&g, "b") + 1);
        assert_eq!(neighbours(&tree, "a"), ["b"]);
        assert_eq!(neighbours(&tree, "b"), ["a", "c"]);
        assert_eq!(neighbours(&tree, "c"), ["b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    fn feasible_tree_of_an_empty_graph_is_empty() {
        let mut g = LayoutGraph::new();
        assert_eq!(feasible_tree(&mut g).node_count(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    fn feasible_tree_of_a_disconnected_graph_spans_its_first_component() {
        let mut g = ranked(&[("a", 0), ("b", 1), ("c", 0)], &[("a", "b")]);
        let tree = feasible_tree(&mut g);
        assert_eq!(tree.nodes(), ["a", "b"]);
    }
}
