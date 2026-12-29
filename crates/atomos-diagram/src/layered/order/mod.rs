// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/mod.rs`; changed by atomos: onto the
//! typed working graph, `tie_keep_first` not taken -- a later order of as few
//! crossings is kept, as dagre's default keeps it --, each rank's order set by
//! `assign_order`, and names in words.
//!
//! The order of the nodes within each rank, chosen to cross as few edges as
//! the heuristic finds: a first order by a depth-first walk, then sweeps
//! down and up the ranks, each rank sorted by its nodes' barycentres
//! against the rank swept from (Sugiyama, Tagawa and Toda's layered
//! method), clusters kept together by the constraints each sweep leaves,
//! the ties broken to the left and to the right in turn. The sweeps stop
//! once four in a row found no fewer crossings, and the best order found
//! is kept -- of several equally good ones the last, as dagre.js 3 does.
//!
//! It takes a graph without cycles whose nodes have their ranks and whose
//! edges have their weights, and gives each node its `order`.

pub(crate) mod barycentre;
pub(crate) mod conflicts;
pub(crate) mod crossings;
pub(crate) mod initial_order;
pub(crate) mod layer_graph;
pub(crate) mod sort;
pub(crate) mod sort_subgraph;
pub(crate) mod subgraph_constraints;

use std::collections::BTreeMap;

use self::crossings::cross_count;
use self::initial_order::init_order;
use self::layer_graph::{Relationship, build_layer_graph, get_root};
use self::sort_subgraph::sort_subgraph;
use self::subgraph_constraints::add_subgraph_constraints;
use crate::layered::graph::Graph;
use crate::layered::labels::LayoutGraph;
use crate::layered::util::{build_layer_matrix, max_rank};

/// Gives each node of `g` its `order` within its rank, crossing as few
/// edges as the sweeps find; a graph without ranked nodes is left as it
/// is.
pub(crate) fn order(g: &mut LayoutGraph) {
    let top_rank = max_rank(g);
    if top_rank < 0 {
        return;
    }
    // The ranks a sweep down orders (1 to the last) and a sweep up (the
    // last but one to 0).
    let down_ranks: Vec<i32> = (1..=top_rank).collect();
    let up_ranks: Vec<i32> = (0..top_rank).rev().collect();
    // Each rank's nodes, a cluster in every rank it spans: the layer graphs
    // are built again from them in every sweep.
    let mut nodes_by_rank: BTreeMap<i32, Vec<String>> = BTreeMap::new();
    for v in g.nodes() {
        if let Some(node) = g.node(&v) {
            if let Some(rank) = node.rank {
                nodes_by_rank.entry(rank).or_default().push(v.clone());
            }
            if let (Some(min_rank), Some(max_rank)) = (node.min_rank, node.max_rank) {
                for rank in min_rank..=max_rank {
                    if Some(rank) != node.rank {
                        nodes_by_rank.entry(rank).or_default().push(v.clone());
                    }
                }
            }
        }
    }
    let layering = init_order(g);
    assign_order(g, &layering);
    // The first sweep always counts fewer crossings than `usize::MAX` and
    // so sets the best layering.
    let mut best_crossings = usize::MAX;
    let mut best: Vec<Vec<String>> = Vec::new();
    // dagre.js: `for (let i = 0, lastBest = 0; lastBest < 4; ++i, ++lastBest)`,
    // `lastBest` set to 0 on each improvement before it is counted on.
    let mut sweep = 0_usize;
    let mut since_best = 0_usize;
    while since_best < 4 {
        let (ranks, relationship) = if sweep.is_multiple_of(2) {
            (&up_ranks, Relationship::OutEdges)
        } else {
            (&down_ranks, Relationship::InEdges)
        };
        let bias_right = sweep % 4 >= 2;
        sweep_layer_graphs(g, ranks, &nodes_by_rank, relationship, bias_right);
        let layering = build_layer_matrix(g);
        let crossings = cross_count(g, &layering);
        if crossings < best_crossings {
            since_best = 0;
            best.clone_from(&layering);
            best_crossings = crossings;
        } else if crossings == best_crossings {
            best = layering;
        }
        sweep += 1;
        since_best += 1;
    }
    assign_order(g, &best);
}

/// One sweep over `ranks`: each rank's layer graph built from `g` as it is
/// now, its nodes sorted and their places written back to `g`, and the
/// constraints of its clusters added for the ranks after it.
///
/// The layer graphs hold copies of the nodes' labels, where dagre.js shares
/// them with the whole graph; building each from `g` after the rank before
/// was written back carries the new places from rank to rank as sharing
/// does.
fn sweep_layer_graphs(
    g: &mut LayoutGraph,
    ranks: &[i32],
    nodes_by_rank: &BTreeMap<i32, Vec<String>>,
    relationship: Relationship,
    bias_right: bool,
) {
    let mut constraints: Graph<(), ()> = Graph::new();
    for &rank in ranks {
        let nodes = nodes_by_rank.get(&rank).map_or(&[][..], Vec::as_slice);
        let layer_graph = build_layer_graph(g, rank, relationship, nodes);
        let root = get_root(&layer_graph);
        let sorted = sort_subgraph(&layer_graph, &root, &constraints, bias_right);
        assign_order(g, std::slice::from_ref(&sorted.vs));
        add_subgraph_constraints(&layer_graph, &mut constraints, &sorted.vs);
    }
}

/// Gives each node of `layering` its place in its rank; an empty name is a
/// place no node holds.
fn assign_order(g: &mut LayoutGraph, layering: &[Vec<String>]) {
    for layer in layering {
        for (place, v) in layer.iter().enumerate() {
            if !v.is_empty()
                && let Some(node) = g.node_mut(v)
            {
                node.order = Some(place);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{LayoutGraph, assign_order, order};
    use crate::layered::graph::GraphOptions;
    use crate::layered::labels::{EdgeLabel, NodeLabel};
    use crate::layered::order::barycentre::BarycentreEntry;
    use crate::layered::order::conflicts::ResolvedEntry;

    /// A directed graph with one edge at most between two nodes.
    pub(super) fn layout_graph() -> LayoutGraph {
        LayoutGraph::new()
    }

    /// A compound graph, a multigraph where `multigraph` holds.
    pub(super) fn compound_graph(multigraph: bool) -> LayoutGraph {
        LayoutGraph::with_options(GraphOptions {
            directed: true,
            multigraph,
            compound: true,
        })
    }

    /// The edge from `v` to `w` of weight `weight`.
    pub(super) fn weighted_edge(g: &mut LayoutGraph, v: &str, w: &str, weight: i32) {
        g.set_edge(
            v,
            w,
            Some(EdgeLabel {
                weight,
                ..EdgeLabel::default()
            }),
            None,
        );
    }

    /// The edge from `v` to `w` with the default label.
    pub(super) fn plain_edge(g: &mut LayoutGraph, v: &str, w: &str) {
        g.set_edge(v, w, Some(EdgeLabel::default()), None);
    }

    /// A node's label with its rank.
    pub(super) fn ranked(rank: i32) -> NodeLabel {
        NodeLabel {
            rank: Some(rank),
            ..NodeLabel::default()
        }
    }

    /// The names as owned strings.
    pub(super) fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    /// A barycentre entry.
    pub(super) fn barycentre_entry(
        v: &str,
        barycentre: Option<f64>,
        weight: Option<i32>,
    ) -> BarycentreEntry {
        BarycentreEntry {
            v: v.to_owned(),
            barycentre,
            weight,
        }
    }

    /// A resolved entry.
    pub(super) fn resolved_entry(
        vs: &[&str],
        i: usize,
        barycentre: Option<f64>,
        weight: Option<i32>,
    ) -> ResolvedEntry {
        ResolvedEntry {
            vs: strings(vs),
            i,
            barycentre,
            weight,
        }
    }

    fn place(g: &LayoutGraph, v: &str) -> Option<usize> {
        g.node(v).and_then(|node| node.order)
    }

    /// The node a with the two children b and c, each ranked.
    fn fork() -> LayoutGraph {
        let mut g = layout_graph();
        for (v, rank) in [("a", 0), ("b", 1), ("c", 1)] {
            g.set_node(v, Some(ranked(rank)));
        }
        plain_edge(&mut g, "a", "b");
        plain_edge(&mut g, "a", "c");
        g
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn every_ranked_node_gets_an_order() {
        let mut g = fork();
        order(&mut g);
        for v in ["a", "b", "c"] {
            assert!(place(&g, v).is_some(), "{v} has no order");
        }
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_nodes_of_one_rank_get_distinct_orders() {
        let mut g = fork();
        g.set_node("d", Some(ranked(2)));
        plain_edge(&mut g, "b", "d");
        plain_edge(&mut g, "c", "d");
        order(&mut g);
        assert_ne!(place(&g, "b"), place(&g, "c"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_graph_without_ranked_nodes_is_left_unordered() {
        let mut g = layout_graph();
        g.set_node("a", Some(NodeLabel::default()));
        order(&mut g);
        assert_eq!(place(&g, "a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_without_a_label_takes_no_part_in_the_order() {
        let mut g = fork();
        g.set_node("unlabelled", None);
        order(&mut g);
        assert!(g.node("unlabelled").is_none());
        assert_ne!(place(&g, "b"), place(&g, "c"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn of_equally_good_orders_the_last_is_kept() {
        // The sweeps find no crossing in every order; the first leaves b
        // first, and the last sweep, biased right, puts c before b.
        let mut last = fork();
        order(&mut last);
        assert_eq!((place(&last, "b"), place(&last, "c")), (Some(1), Some(0)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn a_cluster_spanning_ranks_is_ordered_in_each_with_its_members() {
        let mut g = compound_graph(true);
        g.set_node("a", Some(ranked(0)));
        g.set_node("b", Some(ranked(1)));
        g.set_node("outside", Some(ranked(1)));
        g.set_node(
            "cluster",
            Some(NodeLabel {
                rank: Some(0),
                min_rank: Some(0),
                max_rank: Some(1),
                ..NodeLabel::default()
            }),
        );
        g.set_parent("a", Some("cluster"));
        g.set_parent("b", Some("cluster"));
        plain_edge(&mut g, "a", "b");
        order(&mut g);
        assert_eq!(place(&g, "a"), Some(0));
        assert!(place(&g, "b").is_some() && place(&g, "outside").is_some());
        assert_ne!(place(&g, "b"), place(&g, "outside"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn an_empty_place_of_a_layering_orders_no_node() {
        let mut g = layout_graph();
        g.set_node("a", Some(ranked(0)));
        assign_order(&mut g, &[strings(&["", "a"])]);
        assert_eq!(place(&g, "a"), Some(1));
    }
}
