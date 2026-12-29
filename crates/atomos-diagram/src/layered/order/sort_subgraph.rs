// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/sort_subgraph.rs`; changed by atomos:
//! onto the typed working graph, the borders' predecessors' places by
//! `order_position`, a result with no barycentre read as nought by `unwrap_or`
//! in place of `unwrap`s, the weights widened by `f64::from`, and names in
//! words.
//!
//! The order of a cluster's members within one rank: their barycentres
//! taken, each member that is itself a cluster ordered first and taking
//! part as one entry with its own barycentre, the conflicts with the
//! clusters' constraints resolved, and the entries sorted. A cluster's
//! border nodes stay at its two ends, and add the places of the border
//! nodes before them to its barycentre, so that a cluster keeps to its side
//! from rank to rank.

use std::collections::BTreeMap;

use super::barycentre::{self, BarycentreEntry, order_position};
use super::conflicts;
use super::sort;
use crate::layered::graph::Graph;
use crate::layered::labels::LayoutGraph;

/// A cluster's members in order within a rank, with the barycentre and
/// weight the cluster is sorted by among its siblings.
#[derive(Debug, Clone)]
pub(crate) struct SubgraphResult {
    /// The nodes, in order, the cluster's border nodes at its ends.
    pub(crate) vs: Vec<String>,
    /// The barycentre of the cluster as a whole, where it has one.
    pub(crate) barycentre: Option<f64>,
    /// The weight of that barycentre.
    pub(crate) weight: Option<i32>,
}

/// The members of node `v` of layer graph `g` in their order, each nested
/// cluster ordered in turn, against the constraint graph `cg` (an edge: its
/// first cluster before its second), ties to the right first where
/// `bias_right` holds.
pub(crate) fn sort_subgraph(
    g: &LayoutGraph,
    v: &str,
    cg: &Graph<(), ()>,
    bias_right: bool,
) -> SubgraphResult {
    let mut movable: Vec<String> = g.children(Some(v));
    let node = g.node(v);
    let border_left: Option<String> = node.and_then(|label| label.border_left.first().cloned());
    let border_right: Option<String> = node.and_then(|label| label.border_right.first().cloned());
    if border_left.is_some() {
        movable.retain(|w| Some(w) != border_left.as_ref() && Some(w) != border_right.as_ref());
    }
    let mut barycentres = barycentre::barycentre(g, &movable);
    let mut subgraph_results: BTreeMap<String, SubgraphResult> = BTreeMap::new();
    for entry in &mut barycentres {
        if !g.children(Some(&entry.v)).is_empty() {
            let sub_result = sort_subgraph(g, &entry.v, cg, bias_right);
            if sub_result.barycentre.is_some() {
                merge_barycentres(entry, &sub_result);
            }
            subgraph_results.insert(entry.v.clone(), sub_result);
        }
    }
    let mut entries = conflicts::resolve_conflicts(&barycentres, cg);
    // Each nested cluster's entry stands for its members, in their order.
    for entry in &mut entries {
        entry.vs = entry
            .vs
            .iter()
            .flat_map(|member| {
                subgraph_results
                    .get(member)
                    .map_or_else(|| vec![member.clone()], |sub| sub.vs.clone())
            })
            .collect();
    }
    let mut result = sort::sort(&entries, bias_right);
    if let (Some(left), Some(right)) = (&border_left, &border_right) {
        let mut vs = vec![left.clone()];
        vs.append(&mut result.vs);
        vs.push(right.clone());
        result.vs = vs;
        let left_predecessors = g.predecessors(left).unwrap_or_default();
        if let Some(left_predecessor) = left_predecessors.first() {
            let left_place = order_position(g, left_predecessor);
            let right_place = g
                .predecessors(right)
                .unwrap_or_default()
                .first()
                .map_or(0.0, |right_predecessor| {
                    order_position(g, right_predecessor)
                });
            let barycentre = result.barycentre.unwrap_or(0.0);
            let weight = result.weight.unwrap_or(0);
            result.barycentre = Some(
                (barycentre * f64::from(weight) + left_place + right_place) / f64::from(weight + 2),
            );
            result.weight = Some(weight + 2);
        }
    }
    SubgraphResult {
        vs: result.vs,
        barycentre: result.barycentre,
        weight: result.weight,
    }
}

/// Takes the cluster's barycentre `other` into its entry `target`: the
/// mean of the two weighted by their weights where the entry has one,
/// else the cluster's.
fn merge_barycentres(target: &mut BarycentreEntry, other: &SubgraphResult) {
    if let (Some(target_barycentre), Some(target_weight)) = (target.barycentre, target.weight) {
        // `other` has a barycentre, and so a weight, where this is called.
        let other_barycentre = other.barycentre.unwrap_or(0.0);
        let other_weight = other.weight.unwrap_or(0);
        let total_weight = target_weight + other_weight;
        if total_weight > 0 {
            target.barycentre = Some(
                (target_barycentre * f64::from(target_weight)
                    + other_barycentre * f64::from(other_weight))
                    / f64::from(total_weight),
            );
            target.weight = Some(total_weight);
        }
    } else {
        target.barycentre = other.barycentre;
        target.weight = other.weight;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BarycentreEntry, Graph, LayoutGraph, SubgraphResult, merge_barycentres, sort_subgraph,
    };
    use crate::layered::labels::NodeLabel;
    use crate::layered::order::tests::{compound_graph, strings, weighted_edge};

    /// A compound graph of the nodes 0 to 4, each at its own place.
    fn five_placed_nodes() -> LayoutGraph {
        let mut g = compound_graph(false);
        for (v, order) in [("0", 0), ("1", 1), ("2", 2), ("3", 3), ("4", 4)] {
            g.set_node(
                v,
                Some(NodeLabel {
                    order: Some(order),
                    ..NodeLabel::default()
                }),
            );
        }
        g
    }

    /// Sets each of `members` as an unlabelled-to-default node of `parent`.
    fn members(g: &mut LayoutGraph, parent: &str, members: &[&str]) {
        for member in members {
            if g.node(member).is_none() {
                g.set_node(*member, Some(NodeLabel::default()));
            }
            g.set_parent(member, Some(parent));
        }
    }

    fn sorted(g: &LayoutGraph, v: &str, bias_right: bool) -> SubgraphResult {
        sort_subgraph(g, v, &Graph::new(), bias_right)
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn flat_members_are_sorted_by_barycentre() {
        let mut g = five_placed_nodes();
        weighted_edge(&mut g, "3", "x", 1);
        weighted_edge(&mut g, "1", "y", 2);
        weighted_edge(&mut g, "4", "y", 1);
        members(&mut g, "movable", &["x", "y"]);
        assert_eq!(sorted(&g, "movable", false).vs, ["y", "x"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_member_without_neighbours_keeps_its_place() {
        let mut g = five_placed_nodes();
        weighted_edge(&mut g, "3", "x", 1);
        g.set_node("y", Some(NodeLabel::default()));
        weighted_edge(&mut g, "1", "z", 2);
        weighted_edge(&mut g, "4", "z", 1);
        members(&mut g, "movable", &["x", "y", "z"]);
        assert_eq!(sorted(&g, "movable", false).vs, ["z", "y", "x"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_tie_keeps_the_left_member_first_without_bias() {
        let mut g = five_placed_nodes();
        weighted_edge(&mut g, "1", "x", 1);
        weighted_edge(&mut g, "1", "y", 1);
        members(&mut g, "movable", &["x", "y"]);
        assert_eq!(sorted(&g, "movable", false).vs, ["x", "y"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_tie_puts_the_right_member_first_with_bias() {
        let mut g = five_placed_nodes();
        weighted_edge(&mut g, "1", "x", 1);
        weighted_edge(&mut g, "1", "y", 1);
        members(&mut g, "movable", &["x", "y"]);
        assert_eq!(sorted(&g, "movable", true).vs, ["y", "x"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_result_carries_the_members_weighted_barycentre() {
        let mut g = five_placed_nodes();
        weighted_edge(&mut g, "3", "x", 1);
        weighted_edge(&mut g, "1", "y", 2);
        weighted_edge(&mut g, "4", "y", 1);
        members(&mut g, "movable", &["x", "y"]);
        let result = sorted(&g, "movable", false);
        assert_eq!((result.barycentre, result.weight), (Some(2.25), Some(4)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn a_nested_cluster_without_barycentre_keeps_its_place() {
        let mut g = five_placed_nodes();
        members(&mut g, "y", &["a", "b", "c"]);
        weighted_edge(&mut g, "0", "x", 1);
        weighted_edge(&mut g, "1", "z", 1);
        weighted_edge(&mut g, "2", "y", 1);
        members(&mut g, "movable", &["x", "y", "z"]);
        assert_eq!(sorted(&g, "movable", false).vs, ["x", "z", "a", "b", "c"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn a_nested_cluster_is_sorted_by_its_members_barycentre_too() {
        let mut g = five_placed_nodes();
        members(&mut g, "y", &["a", "b", "c"]);
        weighted_edge(&mut g, "0", "a", 3);
        weighted_edge(&mut g, "0", "x", 1);
        weighted_edge(&mut g, "1", "z", 1);
        weighted_edge(&mut g, "2", "y", 1);
        members(&mut g, "movable", &["x", "y", "z"]);
        assert_eq!(sorted(&g, "movable", false).vs, ["x", "a", "b", "c", "z"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn a_nested_cluster_no_edge_enters_takes_its_members_barycentre() {
        let mut g = five_placed_nodes();
        members(&mut g, "y", &["a", "b", "c"]);
        weighted_edge(&mut g, "0", "a", 1);
        weighted_edge(&mut g, "1", "b", 1);
        weighted_edge(&mut g, "0", "x", 1);
        weighted_edge(&mut g, "1", "z", 1);
        members(&mut g, "movable", &["x", "y", "z"]);
        assert_eq!(sorted(&g, "movable", false).vs, ["x", "a", "b", "c", "z"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn border_nodes_go_to_the_two_ends() {
        let mut g = five_placed_nodes();
        weighted_edge(&mut g, "0", "x", 1);
        weighted_edge(&mut g, "1", "y", 1);
        weighted_edge(&mut g, "2", "z", 1);
        g.set_node(
            "sg1",
            Some(NodeLabel {
                border_left: strings(&["bl"]),
                border_right: strings(&["br"]),
                ..NodeLabel::default()
            }),
        );
        members(&mut g, "sg1", &["x", "y", "z", "bl", "br"]);
        assert_eq!(sorted(&g, "sg1", false).vs, ["bl", "x", "y", "z", "br"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn border_nodes_add_their_predecessors_places_to_the_barycentre() {
        let mut g = five_placed_nodes();
        for (v, order) in [("bl1", 0), ("br1", 1)] {
            g.set_node(
                v,
                Some(NodeLabel {
                    order: Some(order),
                    ..NodeLabel::default()
                }),
            );
        }
        weighted_edge(&mut g, "bl1", "bl2", 1);
        weighted_edge(&mut g, "br1", "br2", 1);
        g.set_node(
            "sg",
            Some(NodeLabel {
                border_left: strings(&["bl2"]),
                border_right: strings(&["br2"]),
                ..NodeLabel::default()
            }),
        );
        members(&mut g, "sg", &["bl2", "br2"]);
        let result = sorted(&g, "sg", false);
        assert_eq!((result.barycentre, result.weight), (Some(0.5), Some(2)));
        assert_eq!(result.vs, ["bl2", "br2"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_right_border_without_predecessor_counts_as_the_first_place() {
        let mut g = five_placed_nodes();
        weighted_edge(&mut g, "3", "bl", 1);
        g.set_node(
            "sg",
            Some(NodeLabel {
                border_left: strings(&["bl"]),
                border_right: strings(&["br"]),
                ..NodeLabel::default()
            }),
        );
        members(&mut g, "sg", &["bl", "br"]);
        let result = sorted(&g, "sg", false);
        assert_eq!((result.barycentre, result.weight), (Some(1.5), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_cluster_entry_with_its_own_barycentre_is_averaged_with_its_members() {
        let mut target = BarycentreEntry {
            v: "c".to_owned(),
            barycentre: Some(1.0),
            weight: Some(1),
        };
        let members_result = SubgraphResult {
            vs: strings(&["a"]),
            barycentre: Some(4.0),
            weight: Some(3),
        };
        merge_barycentres(&mut target, &members_result);
        assert_eq!((target.barycentre, target.weight), (Some(3.25), Some(4)));
        let mut weightless = BarycentreEntry {
            v: "d".to_owned(),
            barycentre: Some(1.0),
            weight: Some(0),
        };
        let nothing = SubgraphResult {
            vs: Vec::new(),
            barycentre: Some(2.0),
            weight: Some(0),
        };
        merge_barycentres(&mut weightless, &nothing);
        assert_eq!(
            (weightless.barycentre, weightless.weight),
            (Some(1.0), Some(0))
        );
    }
}
