// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/barycenter.rs`; changed by atomos: onto
//! the typed working graph, a node's place made a float by one helper
//! (`order_position`) whose cast says its reason, the weights widened by
//! `f64::from`, and the names in atomos's spelling (`barycentre`).
//!
//! The barycentre of each node of a rank being ordered: the mean place of
//! the nodes its edges come from in the rank before, each weighted by its
//! edge's weight. Sorting a rank by its nodes' barycentres pulls each node
//! towards its neighbours and so removes crossings (Sugiyama, Tagawa and
//! Toda's barycentre heuristic). A node no edge enters has no barycentre:
//! it keeps its place among the others.

use crate::layered::labels::LayoutGraph;

/// A node's barycentre and the weight it was taken over.
#[derive(Debug, Clone)]
pub(crate) struct BarycentreEntry {
    /// The node.
    pub(crate) v: String,
    /// The weighted mean of its predecessors' places, where an edge with a
    /// weight enters it.
    pub(crate) barycentre: Option<f64>,
    /// The sum of the weights of the edges that enter it, where any does.
    pub(crate) weight: Option<i32>,
}

/// Each node of `movable`, in its order, with its barycentre over the edges
/// that enter it in `g`: none for a node no edge enters, and no barycentre
/// but a weight of 0 for one whose edges all weigh nothing.
pub(crate) fn barycentre(g: &LayoutGraph, movable: &[String]) -> Vec<BarycentreEntry> {
    movable
        .iter()
        .map(|v| {
            let in_edges = g.in_edges(v, None).unwrap_or_default();
            if in_edges.is_empty() {
                return BarycentreEntry {
                    v: v.clone(),
                    barycentre: None,
                    weight: None,
                };
            }
            let mut sum = 0.0_f64;
            let mut weight = 0_i32;
            for edge in &in_edges {
                // Every edge of a layer graph has a label; the default of 1
                // is dagre's for an edge without one.
                let edge_weight = g.edge_by_obj(edge).map_or(1, |label| label.weight);
                sum += f64::from(edge_weight) * order_position(g, &edge.v);
                weight += edge_weight;
            }
            BarycentreEntry {
                v: v.clone(),
                barycentre: (weight > 0).then(|| sum / f64::from(weight)),
                weight: Some(weight),
            }
        })
        .collect()
}

/// Node `v`'s place in its rank as a number, 0 where it has none yet.
#[expect(
    clippy::cast_precision_loss,
    reason = "a node's place in its rank counts the nodes of one rank, far below the 2^52 a double holds exactly"
)]
pub(crate) fn order_position(g: &LayoutGraph, v: &str) -> f64 {
    g.node(v).and_then(|node| node.order).unwrap_or(0) as f64
}

#[cfg(test)]
mod tests {
    use super::{LayoutGraph, barycentre, order_position};
    use crate::layered::labels::NodeLabel;
    use crate::layered::order::tests::{layout_graph, strings, weighted_edge};

    fn ordered(g: &mut LayoutGraph, v: &str, order: usize) {
        g.set_node(
            v,
            Some(NodeLabel {
                order: Some(order),
                ..NodeLabel::default()
            }),
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_no_edge_enters_has_no_barycentre_and_no_weight() {
        let mut g = layout_graph();
        g.set_node("x", Some(NodeLabel::default()));
        let results = barycentre(&g, &strings(&["x"]));
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].v, "x");
        assert!(results[0].barycentre.is_none());
        assert!(results[0].weight.is_none());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_sole_predecessor_gives_its_own_place() {
        let mut g = layout_graph();
        ordered(&mut g, "a", 2);
        weighted_edge(&mut g, "a", "x", 1);
        let results = barycentre(&g, &strings(&["x"]));
        assert_eq!(results[0].barycentre, Some(2.0));
        assert_eq!(results[0].weight, Some(1));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn several_predecessors_give_the_mean_of_their_places() {
        let mut g = layout_graph();
        ordered(&mut g, "a", 2);
        ordered(&mut g, "b", 4);
        weighted_edge(&mut g, "a", "x", 1);
        weighted_edge(&mut g, "b", "x", 1);
        let results = barycentre(&g, &strings(&["x"]));
        assert_eq!(results[0].barycentre, Some(3.0));
        assert_eq!(results[0].weight, Some(2));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_edge_counts_as_often_as_its_weight() {
        let mut g = layout_graph();
        ordered(&mut g, "a", 2);
        ordered(&mut g, "b", 4);
        weighted_edge(&mut g, "a", "x", 3);
        weighted_edge(&mut g, "b", "x", 1);
        let results = barycentre(&g, &strings(&["x"]));
        assert_eq!(results[0].barycentre, Some(2.5));
        assert_eq!(results[0].weight, Some(4));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn every_node_of_the_movable_rank_gets_its_entry_in_order() {
        let mut g = layout_graph();
        ordered(&mut g, "a", 1);
        ordered(&mut g, "b", 2);
        ordered(&mut g, "c", 4);
        for v in ["x", "y", "z"] {
            g.set_node(v, Some(NodeLabel::default()));
        }
        weighted_edge(&mut g, "a", "x", 1);
        weighted_edge(&mut g, "b", "x", 1);
        weighted_edge(&mut g, "a", "z", 2);
        weighted_edge(&mut g, "c", "z", 1);
        let results = barycentre(&g, &strings(&["x", "y", "z"]));
        let seen: Vec<(&str, Option<f64>, Option<i32>)> = results
            .iter()
            .map(|entry| (entry.v.as_str(), entry.barycentre, entry.weight))
            .collect();
        assert_eq!(
            seen,
            [
                ("x", Some(1.5), Some(2)),
                ("y", None, None),
                ("z", Some(2.0), Some(3))
            ]
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn edges_that_weigh_nothing_give_no_barycentre_but_a_weight_of_zero() {
        let mut g = layout_graph();
        ordered(&mut g, "a", 3);
        weighted_edge(&mut g, "a", "x", 0);
        let results = barycentre(&g, &strings(&["x"]));
        assert!(results[0].barycentre.is_none());
        assert_eq!(results[0].weight, Some(0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_predecessor_without_a_place_counts_as_the_first() {
        let mut g = layout_graph();
        g.set_node("a", Some(NodeLabel::default()));
        weighted_edge(&mut g, "a", "x", 1);
        assert!(order_position(&g, "a").abs() < f64::EPSILON);
        assert_eq!(barycentre(&g, &strings(&["x"]))[0].barycentre, Some(0.0));
    }
}
