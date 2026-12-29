// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/normalize.rs`; changed by atomos: onto the
//! typed working graph, the edge handed on whole in place of its parts, the
//! chain walked by a range of ranks, each dummy's kind typed (`Dummy::Edge`,
//! `Dummy::EdgeLabel`), the undo setting the edge's label once at its end in
//! place of twice, and the name in atomos's spelling (`normalise`).
//!
//! Long edges made short, and made long again: [`run`] cuts every edge that
//! spans more than one rank into edges of one rank each, through a dummy
//! node on every rank between its ends, so that ordering and positioning
//! see only edges between neighbouring ranks; [`undo`] puts each original
//! edge back once the dummies have their places, and keeps those places as
//! the edge's points. The dummy on the rank an edge's label was given is the
//! label's own: it takes the label's size, and gives the label its place.

use super::labels::{Dummy, EdgeLabel, LabelPos, LayoutGraph, NodeLabel, Point};
use super::util::add_dummy_node;
use crate::layered::graph::Edge;

/// Cuts every edge of `g` that spans more than one rank into a chain of
/// edges of one rank each, through a dummy node on every rank between its
/// ends, and adds the first dummy of each chain to `dummy_chains`.
///
/// Every node has its rank, and `g` is acyclic: each edge goes down, so a
/// chain runs from its tail's rank to its head's.
pub(crate) fn run(g: &mut LayoutGraph, dummy_chains: &mut Vec<String>) {
    for edge in g.edges() {
        normalise_edge(g, &edge, dummy_chains);
    }
}

/// Cuts `edge` into a chain of edges of one rank each, where it spans more.
fn normalise_edge(g: &mut LayoutGraph, edge: &Edge, dummy_chains: &mut Vec<String>) {
    let (v, w, name) = (edge.v.as_str(), edge.w.as_str(), edge.name.as_deref());
    // Every node has its rank by now; a missing one is read as rank 0, as
    // dagre reads it.
    let v_rank = g.node(v).and_then(|node| node.rank).unwrap_or(0);
    let w_rank = g.node(w).and_then(|node| node.rank).unwrap_or(0);
    if w_rank == v_rank + 1 {
        return;
    }
    // The edge is one of `g`'s, so it has its label.
    let edge_label = g.edge(v, w, name).cloned().unwrap_or_default();
    let weight = edge_label.weight;
    g.remove_edge(v, w, name);

    let mut previous = v.to_owned();
    for rank in v_rank + 1..w_rank {
        // A label's rank is one of the ranks, a whole number, so it equals
        // the rank it was given exactly.
        let (dummy, width, height, labelpos) = if edge_label.label_rank == Some(f64::from(rank)) {
            (
                Dummy::EdgeLabel,
                edge_label.width,
                edge_label.height,
                edge_label.labelpos,
            )
        } else {
            (Dummy::Edge, 0.0, 0.0, LabelPos::default())
        };
        let attributes = NodeLabel {
            width,
            height,
            edge_label: Some(Box::new(edge_label.clone())),
            edge_obj: Some(edge.clone()),
            rank: Some(rank),
            labelpos,
            ..NodeLabel::default()
        };
        let node = add_dummy_node(g, dummy, attributes, "_d");
        g.set_edge(
            previous.as_str(),
            node.as_str(),
            Some(segment(weight)),
            name,
        );
        if rank == v_rank + 1 {
            dummy_chains.push(node.clone());
        }
        previous = node;
    }
    g.set_edge(previous, w, Some(segment(weight)), name);
}

/// The label of one edge of a chain: the weight of the edge it is cut from.
fn segment(weight: i32) -> EdgeLabel {
    EdgeLabel {
        weight,
        ..EdgeLabel::default()
    }
}

/// Puts back the original edge of every chain that `dummy_chains` names
/// the first dummy of, with its label, and removes the chain's dummies:
/// each dummy's place becomes one of the edge's points, in order, and the
/// label's dummy gives the edge's label its place and size.
///
/// A name that is no dummy of a cut edge -- a node `g` lacks, or one that
/// carries no edge -- starts no chain and is passed over; a chain ends at
/// the first node that is no dummy, or at a dummy no edge leaves.
pub(crate) fn undo(g: &mut LayoutGraph, dummy_chains: &[String]) {
    for start in dummy_chains {
        let Some(first) = g.node(start) else {
            continue;
        };
        let Some(edge) = first.edge_obj.clone() else {
            continue;
        };
        let mut label = first.edge_label.as_deref().cloned().unwrap_or_default();
        let mut v = start.clone();
        while let Some(current) = g.node(&v).cloned()
            && current.dummy.is_some()
        {
            let Some(next) = g
                .successors(&v)
                .and_then(|successors| successors.into_iter().next())
            else {
                break;
            };
            g.remove_node(&v);
            if let (Some(x), Some(y)) = (current.x, current.y) {
                label.points.push(Point { x, y });
            }
            if current.dummy == Some(Dummy::EdgeLabel) {
                label.x = current.x;
                label.y = current.y;
                label.width = current.width;
                label.height = current.height;
            }
            v = next;
        }
        // Set once the chain is gone, the edge comes where dagre sets it
        // before the walk: no edge is set between the two.
        g.set_edge(
            edge.v.as_str(),
            edge.w.as_str(),
            Some(label),
            edge.name.as_deref(),
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::layered::labels::{EdgeLabel, LayoutGraph, NodeLabel};

    /// A graph of `a` on rank 0 and `b` on rank `b_rank`, joined by an edge
    /// labelled `label`.
    fn edge_over(b_rank: i32, label: EdgeLabel) -> LayoutGraph {
        let mut g = LayoutGraph::new();
        for (v, rank) in [("a", 0), ("b", b_rank)] {
            let node = NodeLabel {
                width: 10.0,
                height: 10.0,
                rank: Some(rank),
                ..NodeLabel::default()
            };
            g.set_node(v, Some(node));
        }
        g.set_edge("a", "b", Some(label), None);
        g
    }

    /// The chain of nodes from `v` on, following the one edge that leaves
    /// each, `steps` of them.
    fn chain(g: &LayoutGraph, v: &str, steps: usize) -> Vec<String> {
        let mut nodes = Vec::new();
        let mut current = v.to_owned();
        for _ in 0..steps {
            let successors = g.successors(&current).unwrap();
            assert_eq!(successors.len(), 1, "one edge leaves {current}");
            current = successors[0].clone();
            nodes.push(current.clone());
        }
        nodes
    }

    /// Places the node `v` at `x`, `y`.
    fn place(g: &mut LayoutGraph, v: &str, x: f64, y: f64) {
        let node = g.node_mut(v).unwrap();
        node.x = Some(x);
        node.y = Some(y);
    }

    mod cutting {
        use super::{chain, edge_over};
        use crate::layered::graph::Edge;
        use crate::layered::labels::{Dummy, EdgeLabel};
        use crate::layered::normalise::run;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_edge_of_one_rank_is_left_as_it_is() {
            let mut g = edge_over(1, EdgeLabel::default());
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            assert!(g.has_edge("a", "b", None));
            assert_eq!(chains, Vec::<String>::new());
            assert_eq!(g.node_count(), 2);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn an_edge_over_three_ranks_becomes_a_chain_of_two_dummies() {
            let mut g = edge_over(3, EdgeLabel::default());
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            assert!(!g.has_edge("a", "b", None));
            assert_eq!(chains.len(), 1);
            assert_eq!(g.node_count(), 4);
            let nodes = chain(&g, "a", 3);
            assert_eq!(nodes[0], chains[0]);
            assert_eq!(nodes[2], "b");
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn an_edge_over_two_ranks_passes_one_edge_dummy_on_the_rank_between() {
            let mut g = edge_over(2, EdgeLabel::default());
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            let nodes = chain(&g, "a", 2);
            let dummy = g.node(&nodes[0]).unwrap();
            assert_eq!(dummy.dummy, Some(Dummy::Edge));
            assert_eq!(dummy.rank, Some(1));
            assert_eq!(dummy.edge_obj, Some(Edge::new("a", "b")));
            assert_eq!(nodes[1], "b");
            assert_eq!(chains, vec![nodes[0].clone()]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn a_dummy_off_the_label_rank_has_no_size() {
            let label = EdgeLabel {
                width: 10.0,
                height: 10.0,
                ..EdgeLabel::default()
            };
            let mut g = edge_over(2, label);
            run(&mut g, &mut Vec::new());
            let dummy = g.node(&chain(&g, "a", 1)[0]).unwrap();
            assert_eq!((dummy.width, dummy.height), (0.0, 0.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn every_edge_of_a_chain_keeps_the_weight_of_the_cut_edge() {
            let label = EdgeLabel {
                weight: 2,
                ..EdgeLabel::default()
            };
            let mut g = edge_over(2, label);
            run(&mut g, &mut Vec::new());
            let dummy = chain(&g, "a", 1)[0].clone();
            assert_eq!(g.edge("a", &dummy, None).unwrap().weight, 2);
            assert_eq!(g.edge(&dummy, "b", None).unwrap().weight, 2);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn the_dummy_on_the_label_rank_takes_the_labels_size() {
            let label = EdgeLabel {
                width: 20.0,
                height: 10.0,
                label_rank: Some(2.0),
                ..EdgeLabel::default()
            };
            let mut g = edge_over(4, label);
            run(&mut g, &mut Vec::new());
            let nodes = chain(&g, "a", 2);
            let on_label_rank = g.node(&nodes[1]).unwrap();
            assert_eq!(on_label_rank.dummy, Some(Dummy::EdgeLabel));
            assert_eq!((on_label_rank.width, on_label_rank.height), (20.0, 10.0));
            assert_eq!(g.node(&nodes[0]).unwrap().dummy, Some(Dummy::Edge));
        }
    }

    mod restoring {
        use super::{chain, edge_over, place};
        use crate::layered::graph::{Edge, GraphOptions};
        use crate::layered::labels::{Dummy, EdgeLabel, LayoutGraph, NodeLabel, Point};
        use crate::layered::normalise::{run, undo};

        /// Verifies: REQ-DIAGRAM-41. Technique: state transition. Oracle: reference.
        #[test]
        fn undo_puts_the_cut_edge_back_and_removes_its_dummies() {
            let mut g = edge_over(2, EdgeLabel::default());
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            undo(&mut g, &chains);
            assert!(g.has_edge("a", "b", None));
            assert_eq!(g.node_count(), 2);
            assert_eq!(g.node("a").unwrap().rank, Some(0));
            assert_eq!(g.node("b").unwrap().rank, Some(2));
            assert_eq!(g.edge("a", "b", None).unwrap().points, Vec::<Point>::new());
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undo_keeps_a_dummys_place_as_the_edges_point() {
            let mut g = edge_over(2, EdgeLabel::default());
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            let dummy = chain(&g, "a", 1)[0].clone();
            place(&mut g, &dummy, 5.0, 10.0);
            undo(&mut g, &chains);
            assert_eq!(
                g.edge("a", "b", None).unwrap().points,
                vec![Point::new(5.0, 10.0)]
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undo_keeps_the_places_of_a_long_chain_in_order() {
            let mut g = edge_over(4, EdgeLabel::default());
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            let nodes = chain(&g, "a", 3);
            place(&mut g, &nodes[0], 5.0, 10.0);
            place(&mut g, &nodes[1], 20.0, 25.0);
            place(&mut g, &nodes[2], 100.0, 200.0);
            undo(&mut g, &chains);
            assert_eq!(
                g.edge("a", "b", None).unwrap().points,
                vec![
                    Point::new(5.0, 10.0),
                    Point::new(20.0, 25.0),
                    Point::new(100.0, 200.0)
                ]
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
        #[test]
        fn undo_gives_the_label_the_place_and_size_of_its_dummy() {
            let label = EdgeLabel {
                width: 10.0,
                height: 20.0,
                label_rank: Some(1.0),
                ..EdgeLabel::default()
            };
            let mut g = edge_over(2, label);
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            let dummy = chain(&g, "a", 1)[0].clone();
            place(&mut g, &dummy, 50.0, 60.0);
            let node = g.node_mut(&dummy).unwrap();
            node.width = 20.0;
            node.height = 10.0;
            undo(&mut g, &chains);
            let restored = g.edge("a", "b", None).unwrap();
            assert_eq!((restored.x, restored.y), (Some(50.0), Some(60.0)));
            assert_eq!((restored.width, restored.height), (20.0, 10.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undo_gives_the_label_its_place_inside_a_long_chain() {
            let label = EdgeLabel {
                width: 10.0,
                height: 20.0,
                label_rank: Some(2.0),
                ..EdgeLabel::default()
            };
            let mut g = edge_over(4, label);
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            let on_label_rank = chain(&g, "a", 2)[1].clone();
            place(&mut g, &on_label_rank, 50.0, 60.0);
            let node = g.node_mut(&on_label_rank).unwrap();
            node.width = 20.0;
            node.height = 10.0;
            undo(&mut g, &chains);
            let restored = g.edge("a", "b", None).unwrap();
            assert_eq!((restored.x, restored.y), (Some(50.0), Some(60.0)));
            assert_eq!((restored.width, restored.height), (20.0, 10.0));
            assert_eq!(restored.points, vec![Point::new(50.0, 60.0)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undo_puts_back_each_named_edge_between_the_same_nodes() {
            let mut g = LayoutGraph::with_options(GraphOptions {
                directed: true,
                multigraph: true,
                compound: true,
            });
            for (v, rank) in [("a", 0), ("b", 2)] {
                let node = NodeLabel {
                    rank: Some(rank),
                    ..NodeLabel::default()
                };
                g.set_node(v, Some(node));
            }
            g.set_edge("a", "b", Some(EdgeLabel::default()), Some("bar"));
            g.set_edge("a", "b", Some(EdgeLabel::default()), Some("foo"));
            let mut chains = Vec::new();
            run(&mut g, &mut chains);
            let out = g.out_edges("a", None).unwrap();
            assert_eq!(out.len(), 2);
            for edge in &out {
                let x = if edge.name.as_deref() == Some("bar") {
                    5.0
                } else {
                    15.0
                };
                place(&mut g, &edge.w, x, x * 2.0);
            }
            undo(&mut g, &chains);
            assert!(!g.has_edge("a", "b", None));
            let bar = g.edge("a", "b", Some("bar")).unwrap();
            assert_eq!(bar.points, vec![Point::new(5.0, 10.0)]);
            let foo = g.edge("a", "b", Some("foo")).unwrap();
            assert_eq!(foo.points, vec![Point::new(15.0, 30.0)]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
        #[test]
        fn undo_passes_over_a_name_that_starts_no_chain() {
            let mut g = edge_over(1, EdgeLabel::default());
            undo(&mut g, &["missing".to_owned(), "a".to_owned()]);
            assert_eq!(g.nodes(), vec!["a", "b"]);
            assert_eq!(g.edges(), vec![Edge::new("a", "b")]);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn undo_ends_a_chain_at_a_dummy_no_edge_leaves() {
            let mut g = edge_over(1, EdgeLabel::default());
            g.remove_edge("a", "b", None);
            let dummy = NodeLabel {
                dummy: Some(Dummy::Edge),
                edge_obj: Some(Edge::new("a", "b")),
                x: Some(1.0),
                y: Some(2.0),
                ..NodeLabel::default()
            };
            g.set_node("_d", Some(dummy));
            g.set_edge("a", "_d", Some(EdgeLabel::default()), None);
            undo(&mut g, &["_d".to_owned()]);
            assert!(g.has_node("_d"), "the dummy no edge leaves stays");
            let restored = g.edge("a", "b", None).unwrap();
            assert_eq!(restored.points, Vec::<Point>::new());
        }
    }
}
