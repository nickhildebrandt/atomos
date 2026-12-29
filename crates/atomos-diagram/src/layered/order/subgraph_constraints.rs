// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/add_subgraph_constraints.rs`; changed by
//! atomos: onto the typed working graph, the previous child at each level taken
//! by the map's `insert` and the top's `Option::replace` in place of a read
//! before a write, and names in words.
//!
//! The constraints a rank's order leaves for the ranks after it: where two
//! clusters with the same parent come one after the other in the order just
//! found, the first must stay before the second, so that a cluster's
//! members are not split by another's from rank to rank. Each such pair is
//! an edge of the constraint graph, which later sweeps resolve their
//! barycentres against.

use std::collections::BTreeMap;

use crate::layered::graph::Graph;
use crate::layered::labels::LayoutGraph;

/// Adds to `cg` an edge from each cluster to the next cluster of the same
/// parent met along the order `vs` of layer graph `g`, the top of the
/// hierarchy counting as one parent: walking up from each node, the first
/// level whose cluster differs from the one met there before gives the
/// edge.
pub(crate) fn add_subgraph_constraints(g: &LayoutGraph, cg: &mut Graph<(), ()>, vs: &[String]) {
    let mut previous: BTreeMap<String, String> = BTreeMap::new();
    let mut previous_at_top: Option<String> = None;
    for v in vs {
        let mut child: Option<String> = g.parent(v).map(str::to_owned);
        while let Some(current) = child {
            let parent = g.parent(&current).map(str::to_owned);
            let previous_child = if let Some(parent) = &parent {
                previous.insert(parent.clone(), current.clone())
            } else {
                previous_at_top.replace(current.clone())
            };
            if let Some(previous_child) = previous_child
                && previous_child != current
            {
                cg.set_edge(previous_child, current, None, None);
                break;
            }
            child = parent;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Graph, LayoutGraph, add_subgraph_constraints};
    use crate::layered::labels::NodeLabel;
    use crate::layered::order::tests::{compound_graph, strings};

    fn constraints(g: &LayoutGraph, vs: &[String]) -> Graph<(), ()> {
        let mut cg = Graph::new();
        add_subgraph_constraints(g, &mut cg, vs);
        cg
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn nodes_outside_any_cluster_add_no_constraint() {
        let mut g = compound_graph(false);
        let vs = strings(&["a", "b", "c", "d"]);
        for v in &vs {
            g.set_node(v.clone(), Some(NodeLabel::default()));
        }
        let cg = constraints(&g, &vs);
        assert_eq!(cg.node_count(), 0);
        assert_eq!(cg.edges().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_members_of_one_cluster_side_by_side_add_no_constraint() {
        let mut g = compound_graph(false);
        let vs = strings(&["a", "b", "c"]);
        for v in &vs {
            g.set_parent(v, Some("sg"));
        }
        let cg = constraints(&g, &vs);
        assert_eq!(cg.node_count(), 0);
        assert_eq!(cg.edges().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn two_clusters_one_after_the_other_add_their_constraint() {
        let mut g = compound_graph(false);
        g.set_parent("a", Some("sg1"));
        g.set_parent("b", Some("sg2"));
        let edges = constraints(&g, &strings(&["a", "b"])).edges();
        assert_eq!(edges.len(), 1);
        assert_eq!((edges[0].v.as_str(), edges[0].w.as_str()), ("sg1", "sg2"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn nested_clusters_add_a_constraint_at_each_level_they_differ() {
        let mut g = compound_graph(false);
        let vs = strings(&["a", "b", "c", "d", "e", "f", "g", "h"]);
        for v in &vs {
            g.set_node(v.clone(), Some(NodeLabel::default()));
        }
        for (child, parent) in [
            ("b", "sg2"),
            ("sg2", "sg1"),
            ("c", "sg1"),
            ("d", "sg3"),
            ("sg3", "sg1"),
            ("f", "sg4"),
            ("g", "sg5"),
            ("sg5", "sg4"),
        ] {
            g.set_parent(child, Some(parent));
        }
        let mut edges = constraints(&g, &vs).edges();
        edges.sort_by(|a, b| a.v.cmp(&b.v));
        let pairs: Vec<(&str, &str)> = edges
            .iter()
            .map(|edge| (edge.v.as_str(), edge.w.as_str()))
            .collect();
        assert_eq!(pairs, [("sg1", "sg4"), ("sg2", "sg3")]);
    }
}
