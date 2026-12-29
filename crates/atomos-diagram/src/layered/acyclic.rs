// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/acyclic.rs`; changed by atomos: dagre's
//! depth-first and greedy searches for a feedback arc set replaced by
//! `atomos-graph`'s order, which reports each cycle, an edge closing each
//! turned round until there is an order, a turned edge named by the run's own
//! count (`_rev<n>`) in place of the process's `unique_id`, and the undo
//! unchanged but for names.
//!
//! Cycle removal: the graph made acyclic by turning edges round, and the
//! turned edges put back once the layout is done.
//!
//! The cycles are found where atomos finds every cycle, by `atomos-graph`'s
//! order (decision 0159). Each node is given to it as its place in the
//! order the nodes were set, and each edge `v -> w` as "`w` comes after
//! `v`"; where no order exists it reports each strongly connected component
//! with a shortest cycle through its first node, the first node of the
//! cycle in the order the nodes were set. The edge by which that first
//! node comes after another, the first of the cycle's path, is turned
//! round, so that the first node is drawn above the rest of its cycle, and
//! the order is asked again until there is one.
//!
//! The rounds end. An edge `x -> a` is turned only where `a` is the first
//! node of its component, so set before `x`; turning edges round within a
//! component only splits it, so `x` is never the first node of a component
//! holding `a`, and `a -> x` is never turned back: each edge is turned at
//! most once. The nodes are given by their places, and the edges and the
//! cycles come in their own orders, so the same graph is broken the same
//! way every time, under any names of its nodes. A self-loop is no cycle a
//! turn could break and is left alone; the pipeline sets every self-loop
//! aside before this.
//!
//! This takes the place of dagre's own depth-first and greedy searches for a
//! feedback arc set, so that atomos finds cycles in one place; the undo follows
//! dagre's `acyclic.undo`.

use std::collections::BTreeMap;

use atomos_graph::{Graph, Relation};

use crate::layered::graph::Edge;
use crate::layered::labels::LayoutGraph;

/// Makes `g` acyclic: the edge entering the first node of each cycle
/// `atomos-graph` reports turned round, each turned edge marked as reversed
/// and, in a multigraph, named under a name of its own, until no cycle but
/// a self-loop is left.
pub(crate) fn run(g: &mut LayoutGraph) {
    let mut turned = 0_u64;
    loop {
        let entering = entering_edges(g);
        if entering.is_empty() {
            return;
        }
        for edge in entering {
            // An edge set without a label is turned with the default one.
            let mut label = g
                .remove_edge(&edge.v, &edge.w, edge.name.as_deref())
                .unwrap_or_default();
            label.forward_name.clone_from(&edge.name);
            label.reversed = true;
            // No element's id begins with an underscore, so the turned
            // edge's name is no other edge's between the same two nodes; a
            // graph that is no multigraph keeps no name.
            let name = format!("_rev{turned}");
            turned += 1;
            let name = g.is_multigraph().then_some(name.as_str());
            g.set_edge(&edge.w, &edge.v, Some(label), name);
        }
    }
}

/// The edge entering the first node of each cycle of `g` as
/// `atomos-graph` reports them, in the order of the cycles; none where `g`
/// has no cycle but self-loops.
fn entering_edges(g: &LayoutGraph) -> Vec<Edge> {
    let places: BTreeMap<String, usize> = g
        .nodes()
        .into_iter()
        .enumerate()
        .map(|(place, v)| (v, place))
        .collect();
    let edges: Vec<Edge> = g
        .edges()
        .into_iter()
        .filter(|edge| edge.v != edge.w)
        .collect();
    let graph = Graph::of_edges(
        0..places.len(),
        edges.iter().enumerate().filter_map(|(index, edge)| {
            let (tail, head) = (places.get(&edge.v)?, places.get(&edge.w)?);
            Some((*head, Relation::OrderedAfter, *tail, index))
        }),
    );
    match graph.order(Relation::orders) {
        Ok(_) => Vec::new(),
        Err(cyclic) => cyclic
            .cycles
            .iter()
            .filter_map(|cycle| cycle.path.first())
            .filter_map(|step| edges.get(*step.reason).cloned())
            .collect(),
    }
}

/// Turns every edge [`run`] turned round back to its own direction, under
/// its own name.
pub(crate) fn undo(g: &mut LayoutGraph) {
    let reversed: Vec<Edge> = g
        .edges()
        .into_iter()
        .filter(|edge| g.edge_by_obj(edge).is_some_and(|label| label.reversed))
        .collect();
    for edge in reversed {
        // Every edge here has its label: it was found by it.
        let mut label = g
            .remove_edge(&edge.v, &edge.w, edge.name.as_deref())
            .unwrap_or_default();
        let forward = label.forward_name.take();
        label.reversed = false;
        g.set_edge(&edge.w, &edge.v, Some(label), forward.as_deref());
    }
}

#[cfg(test)]
mod tests {
    use crate::layered::graph::{Edge, GraphOptions};
    use crate::layered::labels::{EdgeLabel, LayoutGraph};

    /// A multigraph, as the pipeline lays every graph out.
    fn multigraph() -> LayoutGraph {
        LayoutGraph::with_options(GraphOptions {
            directed: true,
            multigraph: true,
            compound: true,
        })
    }

    /// `g` with the nodes `nodes` set in that order, then the edges
    /// `edges`, each with the default label.
    fn graph_of(mut g: LayoutGraph, nodes: &[&str], edges: &[(&str, &str)]) -> LayoutGraph {
        for v in nodes {
            g.set_node(*v, None);
        }
        for (v, w) in edges {
            g.set_edge(*v, *w, Some(EdgeLabel::default()), None);
        }
        g
    }

    /// A case of a graph: its nodes in the order they are set, and its
    /// edges.
    type Case = (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    );

    /// An edge's tail, head and name, its length and weight, and whether
    /// it is turned round.
    type Drawn = (String, String, Option<String>, i32, i32, bool);

    /// Every edge of `g` as [`Drawn`], sorted.
    fn drawn(g: &LayoutGraph) -> Vec<Drawn> {
        let mut drawn: Vec<Drawn> = g
            .edges()
            .into_iter()
            .map(|edge| {
                let label = g.edge_by_obj(&edge).expect("an edge of the graph");
                let (minlen, weight, reversed) = (label.minlen, label.weight, label.reversed);
                let Edge { v, w, name } = edge;
                (v, w, name, minlen, weight, reversed)
            })
            .collect();
        drawn.sort();
        drawn
    }

    /// Whether `g` has no cycle but self-loops, as atomos-graph orders it.
    fn is_acyclic(g: &LayoutGraph) -> bool {
        atomos_graph::Graph::of_edges(
            g.nodes(),
            g.edges()
                .into_iter()
                .filter(|edge| edge.v != edge.w)
                .map(|edge| {
                    let relation = atomos_graph::Relation::OrderedAfter;
                    (edge.w, relation, edge.v, String::new())
                }),
        )
        .order(atomos_graph::Relation::orders)
        .is_ok()
    }

    mod breaking {
        use super::{Case, drawn, graph_of, is_acyclic, multigraph};
        use crate::layered::acyclic::run;
        use crate::layered::graph::GraphOptions;
        use crate::layered::labels::{EdgeLabel, LayoutGraph};

        /// Verifies: REQ-DIAGRAM-42. Technique: partition. Oracle: reference.
        #[test]
        fn an_acyclic_graph_keeps_every_edge() {
            const DIAMOND: &[(&str, &str)] = &[("a", "b"), ("a", "c"), ("b", "d"), ("c", "d")];
            let cases: [Case; 3] = [
                (&["a", "b"], &[("a", "b")]),
                (&["a", "b", "c", "d"], DIAMOND),
                (&["d", "c", "b", "a"], DIAMOND),
            ];
            for (nodes, edges) in cases {
                let mut g = graph_of(multigraph(), nodes, edges);
                let before = drawn(&g);
                run(&mut g);
                assert_eq!(drawn(&g), before, "{nodes:?} {edges:?}");
            }
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: scenario. Oracle: reference.
        #[test]
        fn a_cycle_of_four_is_broken_at_its_first_node() {
            let edges = [("a", "b"), ("b", "c"), ("c", "d"), ("d", "a")];
            let mut g = graph_of(multigraph(), &["a", "b", "c", "d"], &edges);
            run(&mut g);
            assert!(is_acyclic(&g));
            assert!(!g.has_edge("d", "a", None));
            let turned = g.edge("a", "d", Some("_rev0")).expect("the turned edge");
            assert!(turned.reversed);
            assert_eq!(turned.forward_name, None);
            assert_eq!(g.edges().len(), 4);
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: boundary. Oracle: reference.
        #[test]
        fn a_two_cycle_becomes_two_edges_one_way() {
            let mut g = multigraph();
            g.set_path(&["a", "b", "a"], Some(EdgeLabel::default()));
            run(&mut g);
            assert!(is_acyclic(&g));
            let edges = g.out_edges("a", Some("b")).unwrap_or_default();
            assert_eq!(edges.len(), 2);
            assert_eq!(g.edges().len(), 2);
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: partition. Oracle: specification.
        #[test]
        fn the_first_node_set_stays_on_top() {
            let cases: [Case; 3] = [
                (&["a", "b"], &[("a", "b"), ("b", "a")]),
                (
                    &["staff", "servers"],
                    &[("staff", "servers"), ("servers", "staff")],
                ),
                (&["c", "a", "b"], &[("a", "b"), ("b", "c"), ("c", "a")]),
            ];
            for (nodes, edges) in cases {
                let mut g = graph_of(multigraph(), nodes, edges);
                run(&mut g);
                assert!(is_acyclic(&g), "{nodes:?}");
                let entering = g.in_edges(nodes[0], None).unwrap_or_default();
                assert!(entering.is_empty(), "{nodes:?}: {} on top", nodes[0]);
            }
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: boundary. Oracle: specification.
        #[test]
        fn a_self_loop_is_left_alone() {
            let mut g = graph_of(multigraph(), &["a", "b"], &[("a", "a"), ("a", "b")]);
            let before = drawn(&g);
            run(&mut g);
            assert_eq!(drawn(&g), before);
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: boundary. Oracle: reference.
        #[test]
        fn an_edge_without_a_label_is_turned_with_the_default_one() {
            let mut g = multigraph();
            g.set_edge("a", "b", Some(EdgeLabel::default()), None);
            g.set_edge("b", "a", None, None);
            run(&mut g);
            assert!(is_acyclic(&g));
            let turned = g.edge("a", "b", Some("_rev0")).expect("the turned edge");
            assert!(turned.reversed);
            assert_eq!((turned.minlen, turned.weight), (1, 1));
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: partition. Oracle: reference.
        #[test]
        fn a_simple_graphs_turned_edge_has_no_name() {
            let simple = LayoutGraph::with_options(GraphOptions::default());
            let edges = [("a", "b"), ("b", "c"), ("c", "a")];
            let mut g = graph_of(simple, &["a", "b", "c"], &edges);
            run(&mut g);
            assert!(is_acyclic(&g));
            let turned = g.edge("a", "c", None).expect("the turned edge");
            assert!(turned.reversed);
        }
    }

    mod undoing {
        use super::{drawn, multigraph};
        use crate::layered::acyclic::{run, undo};
        use crate::layered::labels::EdgeLabel;

        /// An edge's label of length `minlen` and weight `weight`.
        fn label(minlen: i32, weight: i32) -> EdgeLabel {
            EdgeLabel {
                minlen,
                weight,
                ..EdgeLabel::default()
            }
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: state transition. Oracle: reference.
        #[test]
        fn undo_restores_every_edge_its_label_and_its_name() {
            let mut g = multigraph();
            g.set_edge("a", "b", Some(label(2, 3)), None);
            g.set_edge("b", "a", Some(label(3, 4)), Some("back"));
            g.set_edge("b", "a", Some(label(5, 6)), None);
            let before = drawn(&g);
            run(&mut g);
            assert_ne!(drawn(&g), before, "the cycle is broken");
            undo(&mut g);
            assert_eq!(drawn(&g), before);
            let back = g.edge("b", "a", Some("back")).expect("the named edge");
            assert_eq!(back.forward_name, None);
        }
    }

    mod generated {
        use super::{Drawn, drawn, is_acyclic, multigraph};
        use crate::layered::acyclic::{run, undo};
        use crate::layered::labels::{EdgeLabel, LayoutGraph};

        /// A linear congruential generator, Knuth's MMIX constants: the same
        /// graphs every run, with no crate to draw them.
        struct Draws(u64);

        impl Draws {
            /// A number below `bound`.
            fn below(&mut self, bound: usize) -> usize {
                self.0 = self
                    .0
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                usize::try_from(self.0 >> 33).expect("31 bits fit") % bound
            }
        }

        /// A graph drawn: its nodes in the order they are set, and its
        /// edges, each by its tail's and head's places among the nodes.
        type Drawing = (Vec<String>, Vec<(usize, usize)>);

        /// The graphs drawn: up to eight nodes `n0`, `n1` and on, set in a
        /// drawn order, and up to sixteen edges among them, self-loops and
        /// edges between the same two nodes among them.
        fn graphs() -> Vec<Drawing> {
            let mut draws = Draws(0x5eed);
            (0..200)
                .map(|_| {
                    let count = 1 + draws.below(8);
                    let mut nodes: Vec<String> = (0..count).map(|n| format!("n{n}")).collect();
                    for at in (1..count).rev() {
                        let other = draws.below(at + 1);
                        nodes.swap(at, other);
                    }
                    let edges = (0..draws.below(17))
                        .map(|_| (draws.below(count), draws.below(count)))
                        .collect();
                    (nodes, edges)
                })
                .collect()
        }

        /// The graph of `nodes` and `edges`, each node named by `name`,
        /// each edge named and labelled apart.
        fn build(
            nodes: &[String],
            edges: &[(usize, usize)],
            name: impl Fn(&str) -> String,
        ) -> LayoutGraph {
            let mut g = multigraph();
            for v in nodes {
                g.set_node(name(v), None);
            }
            for (index, &(tail, head)) in edges.iter().enumerate() {
                let length = i32::try_from(index).expect("sixteen edges at most");
                let label = EdgeLabel {
                    minlen: length,
                    weight: length + 1,
                    ..EdgeLabel::default()
                };
                let edge_name = format!("edge{index}");
                let (v, w) = (name(&nodes[tail]), name(&nodes[head]));
                g.set_edge(v, w, Some(label), Some(&edge_name));
            }
            g
        }

        /// A node `n<k>` named `m<9 - k>`: the names sorted the other way.
        fn renamed(v: &str) -> String {
            let place: usize = v[1..].parse().expect("a node n<k>");
            format!("m{}", 9 - place)
        }

        /// The edges of `g` that are turned round, sorted.
        fn turned(g: &LayoutGraph) -> Vec<Drawn> {
            drawn(g).into_iter().filter(|edge| edge.5).collect()
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: property. Oracle: specification.
        #[test]
        fn every_generated_graph_is_left_acyclic_and_undone_whole() {
            for (nodes, edges) in graphs() {
                let mut g = build(&nodes, &edges, str::to_owned);
                let before = drawn(&g);
                run(&mut g);
                assert!(is_acyclic(&g), "{nodes:?} {edges:?}");
                undo(&mut g);
                assert_eq!(drawn(&g), before, "{nodes:?} {edges:?}");
            }
        }

        /// Verifies: REQ-DIAGRAM-43. Technique: property. Oracle: specification.
        #[test]
        fn every_generated_graph_is_broken_the_same_way_twice() {
            for (nodes, edges) in graphs() {
                let mut first = build(&nodes, &edges, str::to_owned);
                let mut second = build(&nodes, &edges, str::to_owned);
                run(&mut first);
                run(&mut second);
                assert_eq!(drawn(&first), drawn(&second), "{nodes:?} {edges:?}");
            }
        }

        /// Verifies: REQ-DIAGRAM-42. Technique: property. Oracle: specification.
        #[test]
        fn every_generated_graph_is_broken_the_same_way_under_other_names() {
            for (nodes, edges) in graphs() {
                let mut named = build(&nodes, &edges, str::to_owned);
                let mut other = build(&nodes, &edges, renamed);
                run(&mut named);
                run(&mut other);
                let mut expected: Vec<Drawn> = turned(&named)
                    .into_iter()
                    .map(|(v, w, name, minlen, weight, reversed)| {
                        (renamed(&v), renamed(&w), name, minlen, weight, reversed)
                    })
                    .collect();
                expected.sort();
                assert_eq!(turned(&other), expected, "{nodes:?} {edges:?}");
            }
        }
    }
}
