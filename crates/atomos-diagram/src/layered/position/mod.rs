// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/position/mod.rs`; changed by atomos: onto the
//! typed working graph and its typed label, the rank alignment (`rank_align`)
//! not taken -- every node centred in its rank, dagre's default --, and the
//! tallest node of a rank found once.
//!
//! The coordinates of every node of a layered drawing: down the ranks, each
//! rank below the tallest node of the one above it and the rank separation,
//! its nodes in its middle; and across, by the method of Brandes and Koepf
//! ([`brandes_koepf`]).

pub(crate) mod brandes_koepf;

use crate::layered::labels::LayoutGraph;
use crate::layered::util::build_layer_matrix;

/// Gives every node of `g` its coordinates; each node has its rank and its
/// order already.
pub(crate) fn position(g: &mut LayoutGraph) {
    position_y(g);
    position_x(g);
}

/// Gives every node its vertical coordinate: each rank begins below the
/// tallest node of the rank above it and the rank separation, and a node
/// lies in the rank's middle.
fn position_y(g: &mut LayoutGraph) {
    let layering = build_layer_matrix(g);
    let ranksep = g.graph_label().ranksep;
    let mut top: f64 = 0.0;
    for layer in &layering {
        // The rank's nodes with their heights; a rank's empty places are no
        // node's.
        let heights: Vec<(String, f64)> = layer
            .iter()
            .filter(|v| !v.is_empty())
            .filter_map(|v| g.node(v).map(|label| (v.clone(), label.height)))
            .collect();
        let tallest = heights
            .iter()
            .map(|(_, height)| *height)
            .fold(0.0_f64, f64::max);
        let y = top + tallest / 2.0;
        for (v, _) in heights {
            let Some(node) = g.node_mut(&v) else { continue };
            node.y = Some(y);
        }
        top += tallest + ranksep;
    }
}

/// Gives every node its horizontal coordinate, by [`brandes_koepf`].
fn position_x(g: &mut LayoutGraph) {
    for (v, x) in brandes_koepf::position_x(g) {
        let Some(node) = g.node_mut(&v) else { continue };
        node.x = Some(x);
    }
}

#[cfg(test)]
mod tests {
    use super::{LayoutGraph, position};
    use crate::layered::labels::{EdgeLabel, NodeLabel};

    /// A graph of `nodes`, each with its name, rank, order and height, all
    /// 50 wide, and `edges` between them.
    fn ranked(nodes: &[(&str, i32, usize, f64)], edges: &[(&str, &str)]) -> LayoutGraph {
        let mut g = LayoutGraph::new();
        for &(v, rank, order, height) in nodes {
            let label = NodeLabel {
                width: 50.0,
                height,
                rank: Some(rank),
                order: Some(order),
                ..Default::default()
            };
            g.set_node(v, Some(label));
        }
        for &(v, w) in edges {
            g.set_edge(v, w, Some(EdgeLabel::default()), None);
        }
        g
    }

    /// Node `v`'s coordinates.
    fn at(g: &LayoutGraph, v: &str) -> (Option<f64>, Option<f64>) {
        let label = g.node(v).expect("the node was set");
        (label.x, label.y)
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn every_node_gets_both_coordinates() {
        let mut g = ranked(&[("a", 0, 0, 20.0), ("b", 1, 0, 20.0)], &[("a", "b")]);
        position(&mut g);
        for v in ["a", "b"] {
            let (x, y) = at(&g, v);
            assert!(x.is_some() && y.is_some(), "{v}");
        }
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_later_rank_lies_lower() {
        let mut g = ranked(&[("a", 0, 0, 20.0), ("b", 1, 0, 20.0)], &[("a", "b")]);
        position(&mut g);
        assert!(at(&g, "b").1 > at(&g, "a").1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn two_nodes_of_one_rank_lie_apart_in_their_order() {
        let mut g = ranked(&[("a", 0, 0, 20.0), ("b", 0, 1, 20.0)], &[]);
        position(&mut g);
        assert!(at(&g, "b").0 > at(&g, "a").0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn three_ranks_lie_in_their_order() {
        let mut g = ranked(
            &[("a", 0, 0, 20.0), ("b", 1, 0, 20.0), ("c", 2, 0, 20.0)],
            &[("a", "b"), ("b", "c")],
        );
        position(&mut g);
        let (a, b, c) = (at(&g, "a").1, at(&g, "b").1, at(&g, "c").1);
        assert!(a < b && b < c);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_rank_sets_its_nodes_in_its_middle() {
        // Rank 0 is 40 high; rank 1 begins at 40 and the separation, 50.
        let mut g = ranked(
            &[("a", 0, 0, 20.0), ("b", 0, 1, 40.0), ("c", 1, 0, 10.0)],
            &[("a", "c")],
        );
        g.graph_label_mut().ranksep = 50.0;
        position(&mut g);
        let ys = [at(&g, "a").1, at(&g, "b").1, at(&g, "c").1];
        assert_eq!(ys, [20.0, 20.0, 95.0].map(Some));
    }
}
