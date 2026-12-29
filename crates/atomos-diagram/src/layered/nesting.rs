// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/nesting_graph.rs`; changed by atomos: onto the
//! typed working graph and its typed label, the root returned whole in place of
//! an `Option`, the depths and the separation kept as `i32` in place of a
//! `usize` cast at each use, the recursion's arguments gathered in one struct
//! (`Nesting`), and each dummy's kind typed.
//!
//! The nesting graph: a cluster's members kept between its top and its
//! bottom while ranks are assigned, and every graph made connected, as the
//! network simplex method needs.
//!
//! A root node is added above everything. Each cluster gets a border node
//! at its top and one at its bottom, and edges from its top to each member
//! and from each member to its bottom, heavy enough to keep the cluster
//! compact; every node and every top-level cluster hangs from the root by
//! an edge of no weight. The edges of the graph itself are lengthened by
//! the nesting's factor so that nodes fall on ranks between the borders'.
//! The layout runs it on every graph, clustered or not, as dagre.js does,
//! and [`cleanup`] takes the root and the nesting edges away once ranks
//! are assigned.

use std::collections::BTreeMap;

use super::labels::{Dummy, EdgeLabel, LayoutGraph, NodeLabel};
use super::util::{add_border_node, add_dummy_node};

/// Adds the nesting graph to `g`: its root, each cluster's top and bottom
/// border nodes and the nesting edges; lengthens `g`'s own edges by the
/// nesting factor and records the root and the factor in `g`'s label.
/// Returns the root's name.
pub(crate) fn run(g: &mut LayoutGraph) -> String {
    let root = add_dummy_node(g, Dummy::Root, NodeLabel::default(), "_root");
    let depths = tree_depths(g);
    let height = depths.values().copied().max().unwrap_or(1) - 1;
    let node_sep = 2 * height + 1;
    // Nodes fall on every node_sep-th rank, the borders between them.
    for edge in g.edges() {
        g.edge_mut(&edge.v, &edge.w, edge.name.as_deref())
            .into_iter()
            .for_each(|label| label.minlen *= node_sep);
    }
    // A weight that outweighs every edge of the graph together, to keep
    // clusters compact.
    let weight: i32 = g
        .edges()
        .iter()
        .filter_map(|edge| g.edge_by_obj(edge).map(|label| label.weight))
        .sum::<i32>()
        + 1;
    let graph_label = g.graph_label_mut();
    graph_label.nesting_root = Some(root.clone());
    graph_label.node_rank_factor = Some(f64::from(node_sep));
    let nesting = Nesting {
        root: &root,
        node_sep,
        weight,
        height,
        depths: &depths,
    };
    for child in g.children(None) {
        nesting.add(g, &child);
    }
    root
}

/// What every cluster's nesting edges are made from.
struct Nesting<'a> {
    /// The nesting graph's root.
    root: &'a str,
    /// The factor every edge is lengthened by.
    node_sep: i32,
    /// The weight of an edge from a cluster's border to a member.
    weight: i32,
    /// How deep the clusters nest, the top level counted as 0.
    height: i32,
    /// Each node's depth, 1 at the top.
    depths: &'a BTreeMap<String, i32>,
}

impl Nesting<'_> {
    /// Adds the nesting of `v`: an edge from the root to it where it holds
    /// nothing, and otherwise its borders, its members' nesting and the
    /// edges that keep them between its borders.
    fn add(&self, g: &mut LayoutGraph, v: &str) {
        let children = g.children(Some(v));
        if children.is_empty() {
            if v != self.root {
                let label = EdgeLabel {
                    weight: 0,
                    minlen: self.node_sep,
                    ..EdgeLabel::default()
                };
                g.set_edge(self.root, v, Some(label), None);
            }
            return;
        }
        let top = add_border_node(g, "_bt", None, None);
        let bottom = add_border_node(g, "_bb", None, None);
        // A cluster named only as a parent has no label of its own yet.
        if g.node(v).is_none() {
            g.set_node(v, Some(NodeLabel::default()));
        }
        g.set_parent(&top, Some(v));
        g.set_parent(&bottom, Some(v));
        g.node_mut(v).into_iter().for_each(|label| {
            label.border_top = Some(top.clone());
            label.border_bottom = Some(bottom.clone());
        });
        let depth = self.depths.get(v).copied().unwrap_or(0);
        for child in children {
            self.add(g, &child);
            let child_label = g.node(&child);
            let child_top = child_label.and_then(|label| label.border_top.clone());
            let child_bottom = child_label.and_then(|label| label.border_bottom.clone());
            // A member cluster sits between its own borders; a member node
            // is held twice as hard.
            let weight = if child_top.is_some() {
                self.weight
            } else {
                2 * self.weight
            };
            let child_top = child_top.unwrap_or_else(|| child.clone());
            let child_bottom = child_bottom.unwrap_or_else(|| child.clone());
            let minlen = if child_top == child_bottom {
                self.height - depth + 1
            } else {
                1
            };
            let nesting_edge = |weight, minlen| EdgeLabel {
                weight,
                minlen,
                nesting_edge: true,
                ..EdgeLabel::default()
            };
            g.set_edge(
                top.as_str(),
                child_top,
                Some(nesting_edge(weight, minlen)),
                None,
            );
            g.set_edge(
                child_bottom,
                bottom.as_str(),
                Some(nesting_edge(weight, minlen)),
                None,
            );
        }
        if g.parent(v).is_none() {
            let label = EdgeLabel {
                weight: 0,
                minlen: self.height + depth,
                ..EdgeLabel::default()
            };
            g.set_edge(self.root, top, Some(label), None);
        }
    }
}

/// Each node's depth in `g`'s nesting: 1 for a node at the top, one more
/// for each cluster around it.
fn tree_depths(g: &LayoutGraph) -> BTreeMap<String, i32> {
    let mut depths = BTreeMap::new();
    for v in g.children(None) {
        record_depth(g, &v, 1, &mut depths);
    }
    depths
}

/// Records `depth` for `v` and one more for each node below it.
fn record_depth(g: &LayoutGraph, v: &str, depth: i32, depths: &mut BTreeMap<String, i32>) {
    for child in g.children(Some(v)) {
        record_depth(g, &child, depth + 1, depths);
    }
    depths.insert(v.to_owned(), depth);
}

/// Takes the nesting graph out of `g` again: its root `nesting_root` and
/// every nesting edge; the border nodes stay for the layout's later steps.
pub(crate) fn cleanup(g: &mut LayoutGraph, nesting_root: &str) {
    g.remove_node(nesting_root);
    let nesting_edges: Vec<_> = g
        .edges()
        .into_iter()
        .filter(|edge| g.edge_by_obj(edge).is_some_and(|label| label.nesting_edge))
        .collect();
    for edge in nesting_edges {
        g.remove_edge(&edge.v, &edge.w, edge.name.as_deref());
    }
}

#[cfg(test)]
mod tests {
    use super::{cleanup, run};
    use crate::layered::graph::GraphOptions;
    use crate::layered::labels::{Dummy, EdgeLabel, LayoutGraph, NodeLabel};

    /// A compound graph of the nodes `nodes`, each with a default label.
    fn compound(nodes: &[&str]) -> LayoutGraph {
        let mut g = LayoutGraph::with_options(GraphOptions {
            directed: true,
            multigraph: false,
            compound: true,
        });
        for v in nodes {
            g.set_node(*v, Some(NodeLabel::default()));
        }
        g
    }

    /// An edge label of minimum length 1 and of weight `weight`.
    fn weighted(weight: i32) -> EdgeLabel {
        EdgeLabel {
            weight,
            ..EdgeLabel::default()
        }
    }

    fn label(g: &LayoutGraph, v: &str) -> NodeLabel {
        g.node(v).cloned().expect("a labelled node")
    }

    fn edge(g: &LayoutGraph, v: &str, w: &str) -> EdgeLabel {
        g.edge(v, w, None).cloned().expect("an edge")
    }

    fn top(g: &LayoutGraph, v: &str) -> String {
        label(g, v).border_top.expect("a cluster's top")
    }

    fn bottom(g: &LayoutGraph, v: &str) -> String {
        label(g, v).border_bottom.expect("a cluster's bottom")
    }

    fn root(g: &LayoutGraph) -> String {
        g.graph_label()
            .nesting_root
            .clone()
            .expect("the nesting root")
    }

    /// How many connected components `g` has, its edges taken both ways.
    fn component_count(g: &LayoutGraph) -> usize {
        let mut seen = std::collections::BTreeSet::new();
        let mut count = 0;
        for start in g.nodes() {
            if !seen.insert(start.clone()) {
                continue;
            }
            count += 1;
            let mut stack = vec![start];
            while let Some(v) = stack.pop() {
                for next in g.neighbours(&v).unwrap_or_default() {
                    if seen.insert(next.clone()) {
                        stack.push(next);
                    }
                }
            }
        }
        count
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn nesting_connects_a_disconnected_graph() {
        let mut g = compound(&["a", "b"]);
        assert_eq!(component_count(&g), 2);
        run(&mut g);
        assert_eq!(component_count(&g), 1);
        assert!(g.has_node("a") && g.has_node("b"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn nesting_adds_border_nodes_at_a_clusters_top_and_bottom() {
        let mut g = compound(&["a"]);
        g.set_parent("a", Some("cluster"));
        run(&mut g);
        let (top, bottom) = (top(&g, "cluster"), bottom(&g, "cluster"));
        assert_eq!(g.parent(&top), Some("cluster"));
        assert_eq!(g.parent(&bottom), Some("cluster"));
        assert_eq!(g.out_edges(&top, Some("a")).unwrap_or_default().len(), 1);
        assert_eq!(edge(&g, &top, "a").minlen, 1);
        assert_eq!(g.out_edges("a", Some(&bottom)).unwrap_or_default().len(), 1);
        assert_eq!(edge(&g, "a", &bottom).minlen, 1);
        for border in [&top, &bottom] {
            let border = label(&g, border);
            assert_eq!(border.dummy, Some(Dummy::Border));
            assert!(border.width == 0.0 && border.height == 0.0);
        }
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn nesting_joins_the_borders_of_nested_clusters() {
        let mut g = compound(&["a"]);
        g.set_parent("inner", Some("outer"));
        g.set_parent("a", Some("inner"));
        run(&mut g);
        assert_eq!(edge(&g, &top(&g, "outer"), &top(&g, "inner")).minlen, 1);
        assert_eq!(
            edge(&g, &bottom(&g, "inner"), &bottom(&g, "outer")).minlen,
            1
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn nesting_weighs_border_edges_above_all_other_edges() {
        let mut g = compound(&["a", "b", "x"]);
        g.set_parent("x", Some("cluster"));
        g.set_edge("a", "x", Some(weighted(100)), None);
        g.set_edge("x", "b", Some(weighted(200)), None);
        run(&mut g);
        assert!(edge(&g, &top(&g, "cluster"), "x").weight > 300);
        assert!(edge(&g, "x", &bottom(&g, "cluster")).weight > 300);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn nesting_hangs_each_top_level_cluster_from_the_root() {
        let mut g = compound(&["a"]);
        g.set_parent("a", Some("cluster"));
        run(&mut g);
        let top = top(&g, "cluster");
        assert_eq!(
            g.out_edges(&root(&g), Some(&top)).unwrap_or_default().len(),
            1
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn nesting_hangs_each_node_from_the_root_by_its_depth() {
        let mut flat = compound(&["a"]);
        let mut one = compound(&["a"]);
        one.set_parent("a", Some("cluster"));
        let mut two = compound(&["a"]);
        two.set_parent("inner", Some("outer"));
        two.set_parent("a", Some("inner"));
        for (g, minlen) in [(&mut flat, 1), (&mut one, 3), (&mut two, 5)] {
            run(g);
            let root = root(g);
            assert_eq!(g.out_edges(&root, Some("a")).unwrap_or_default().len(), 1);
            let hang = edge(g, &root, "a");
            assert_eq!((hang.weight, hang.minlen), (0, minlen));
        }
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn nesting_adds_no_edge_from_the_root_to_itself() {
        let mut g = compound(&["a"]);
        run(&mut g);
        let root = root(&g);
        assert_eq!(g.out_edges(&root, Some(&root)).unwrap_or_default().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn nesting_lengthens_edges_by_the_nesting_factor() {
        let mut flat = compound(&[]);
        let mut one = compound(&["a"]);
        one.set_parent("a", Some("cluster"));
        let mut two = compound(&["a"]);
        two.set_parent("inner", Some("outer"));
        two.set_parent("a", Some("inner"));
        for (g, minlen) in [(&mut flat, 1), (&mut one, 3), (&mut two, 5)] {
            g.set_edge("a", "b", Some(weighted(1)), None);
            run(g);
            assert_eq!(edge(g, "a", "b").minlen, minlen);
        }
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn nesting_spaces_the_members_of_nested_clusters_by_their_depth() {
        let mut g = compound(&["a", "b"]);
        g.set_parent("a", Some("outer"));
        g.set_parent("inner", Some("outer"));
        g.set_parent("b", Some("inner"));
        run(&mut g);
        let (outer_top, outer_bottom) = (top(&g, "outer"), bottom(&g, "outer"));
        let (inner_top, inner_bottom) = (top(&g, "inner"), bottom(&g, "inner"));
        assert_eq!(edge(&g, &root(&g), &outer_top).minlen, 3);
        assert_eq!(edge(&g, &outer_top, &inner_top).minlen, 1);
        assert_eq!(edge(&g, &outer_top, "a").minlen, 2);
        assert_eq!(edge(&g, "a", &outer_bottom).minlen, 2);
        assert_eq!(edge(&g, &inner_top, "b").minlen, 1);
        assert_eq!(edge(&g, "b", &inner_bottom).minlen, 1);
        assert_eq!(edge(&g, &inner_bottom, &outer_bottom).minlen, 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: state transition. Oracle: reference.
    #[test]
    fn cleanup_removes_the_nesting_edges() {
        let mut g = compound(&["a"]);
        g.set_parent("a", Some("cluster"));
        g.set_edge("a", "b", Some(weighted(1)), None);
        run(&mut g);
        let root = root(&g);
        cleanup(&mut g, &root);
        assert_eq!(g.successors("a").unwrap_or_default(), ["b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: state transition. Oracle: reference.
    #[test]
    fn cleanup_removes_the_root_and_keeps_the_borders() {
        let mut g = compound(&["a"]);
        g.set_parent("a", Some("cluster"));
        run(&mut g);
        let root = root(&g);
        cleanup(&mut g, &root);
        // The cluster, its top and bottom and "a".
        assert_eq!(g.node_count(), 4);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    fn nesting_records_its_root_and_factor_in_the_graphs_label() {
        let mut g = compound(&["a"]);
        g.set_parent("a", Some("cluster"));
        let root = run(&mut g);
        assert_eq!(g.graph_label().nesting_root.as_deref(), Some(root.as_str()));
        assert_eq!(g.graph_label().node_rank_factor, Some(3.0));
        assert_eq!(label(&g, &root).dummy, Some(Dummy::Root));
    }
}
