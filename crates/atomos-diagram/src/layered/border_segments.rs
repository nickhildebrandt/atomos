// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/add_border_segments.rs`; changed by atomos:
//! onto the typed working graph (`LayoutGraph`), a side's node made as a dummy
//! of the typed kind `Dummy::Border`, the two sides' lists reached by one
//! helper (`side`), the rank's cast to an index said with its reason, and names
//! in words.
//!
//! A cluster's sides: on every rank a cluster spans, a dummy node on its
//! left and one on its right, each side's dummies joined from rank to rank
//! by edges, so that ordering keeps the cluster's members between its sides
//! and positioning gives the cluster its width.
//!
//! A cluster keeps its sides' dummies by rank: the dummy of rank `r` at
//! index `r` of its `border_left` and `border_right`, an index below the
//! cluster's first rank holding an empty name, as dagre.js keeps them in a
//! sparse array; the layer graphs read them by rank.

use super::labels::{BorderType, Dummy, EdgeLabel, LayoutGraph, NodeLabel};
use super::util::add_dummy_node;

/// Adds the left and the right side to every cluster of `g`, a node with
/// members and its ranks, on each of its ranks.
pub(crate) fn add_border_segments(g: &mut LayoutGraph) {
    let clusters: Vec<(String, i32, i32)> = g
        .nodes()
        .into_iter()
        .filter_map(|v| {
            let node = g.node(&v)?;
            let ranks = (node.min_rank?, node.max_rank?);
            (!g.children(Some(&v)).is_empty()).then_some((v, ranks.0, ranks.1))
        })
        .collect();
    for (v, min_rank, max_rank) in clusters {
        for rank in min_rank..=max_rank {
            add_side(g, &v, BorderType::Left, "_bl", rank);
            add_side(g, &v, BorderType::Right, "_br", rank);
        }
    }
}

/// The dummies of `cluster`'s side `side`, by rank.
fn side(cluster: &mut NodeLabel, side: BorderType) -> &mut Vec<String> {
    match side {
        BorderType::Left => &mut cluster.border_left,
        BorderType::Right => &mut cluster.border_right,
    }
}

/// Adds the dummy of `cluster`'s side `border_type` on `rank`, in the
/// cluster, joined by an edge to the side's dummy on the rank above where
/// there is one. A cluster the graph holds no label of keeps no list of its
/// sides, and its dummy is joined to none.
#[expect(
    clippy::cast_sign_loss,
    reason = "ranks are normalised to begin at 0 before a cluster's sides are added, so a rank is \
              never negative"
)]
fn add_side(g: &mut LayoutGraph, cluster: &str, border_type: BorderType, prefix: &str, rank: i32) {
    let label = NodeLabel {
        rank: Some(rank),
        border_type: Some(border_type),
        ..NodeLabel::default()
    };
    let node = add_dummy_node(g, Dummy::Border, label, prefix);
    g.set_parent(&node, Some(cluster));
    let index = rank as usize;
    let mut above = None;
    if let Some(label) = g.node_mut(cluster) {
        let dummies = side(label, border_type);
        above = index
            .checked_sub(1)
            .and_then(|previous| dummies.get(previous))
            .filter(|name| !name.is_empty())
            .cloned();
        dummies.resize(dummies.len().max(index + 1), String::new());
        dummies[index].clone_from(&node);
    }
    if let Some(above) = above {
        g.set_edge(above, node, Some(EdgeLabel::default()), None);
    }
}

#[cfg(test)]
mod tests {
    use super::{add_border_segments, add_side};
    use crate::layered::graph::GraphOptions;
    use crate::layered::labels::{BorderType, Dummy, LayoutGraph, NodeLabel};

    /// A compound graph with the cluster `cluster` of the ranks from `min`
    /// to `max`, holding the node `member`.
    fn with_cluster(g: &mut LayoutGraph, cluster: &str, member: &str, min: i32, max: i32) {
        let label = NodeLabel {
            min_rank: Some(min),
            max_rank: Some(max),
            ..NodeLabel::default()
        };
        g.set_node(cluster, Some(label));
        g.set_node(member, Some(NodeLabel::default()));
        g.set_parent(member, Some(cluster));
    }

    /// An empty compound graph.
    fn compound() -> LayoutGraph {
        LayoutGraph::with_options(GraphOptions {
            directed: true,
            multigraph: false,
            compound: true,
        })
    }

    /// Asserts that `v` is a dummy of the side `side` on `rank` in `cluster`.
    fn assert_side(g: &LayoutGraph, v: &str, side: BorderType, rank: i32, cluster: &str) {
        let node = g.node(v).unwrap();
        assert_eq!(node.dummy, Some(Dummy::Border));
        assert_eq!(node.border_type, Some(side));
        assert_eq!(node.rank, Some(rank));
        assert_eq!((node.width, node.height), (0.0, 0.0));
        assert_eq!(g.parent(v), Some(cluster));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_graph_that_is_not_compound_gets_no_sides() {
        let mut g = LayoutGraph::new();
        let a = NodeLabel {
            rank: Some(0),
            ..NodeLabel::default()
        };
        g.set_node("a", Some(a));
        add_border_segments(&mut g);
        assert_eq!(g.nodes(), vec!["a"]);
        assert_eq!(g.node("a").unwrap().rank, Some(0));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_compound_graph_without_clusters_gets_no_sides() {
        let mut g = compound();
        let a = NodeLabel {
            rank: Some(0),
            min_rank: Some(0),
            max_rank: Some(0),
            ..NodeLabel::default()
        };
        g.set_node("a", Some(a));
        g.set_node("b", Some(NodeLabel::default()));
        add_border_segments(&mut g);
        assert_eq!(g.nodes(), vec!["a", "b"]);
        assert_eq!(g.node("a").unwrap().border_left, Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_cluster_of_one_rank_gets_one_dummy_on_each_side() {
        let mut g = compound();
        with_cluster(&mut g, "sg", "child", 1, 1);
        add_border_segments(&mut g);
        let cluster = g.node("sg").unwrap();
        assert_eq!(cluster.border_left.len(), 2);
        assert_eq!(cluster.border_right.len(), 2);
        assert_eq!(cluster.border_left[0], "");
        assert_eq!(cluster.border_right[0], "");
        assert_side(&g, &cluster.border_left[1], BorderType::Left, 1, "sg");
        assert_side(&g, &cluster.border_right[1], BorderType::Right, 1, "sg");
        assert_eq!(g.edges(), Vec::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_cluster_of_two_ranks_gets_each_side_joined_from_rank_to_rank() {
        let mut g = compound();
        with_cluster(&mut g, "sg", "child", 1, 2);
        add_border_segments(&mut g);
        let cluster = g.node("sg").unwrap();
        assert_eq!(cluster.border_left.len(), 3);
        assert_eq!(cluster.border_right.len(), 3);
        assert_eq!(cluster.border_left[0], "");
        assert_eq!(cluster.border_right[0], "");
        for rank in [1, 2] {
            let index = usize::try_from(rank).unwrap();
            assert_side(
                &g,
                &cluster.border_left[index],
                BorderType::Left,
                rank,
                "sg",
            );
            assert_side(
                &g,
                &cluster.border_right[index],
                BorderType::Right,
                rank,
                "sg",
            );
        }
        assert!(g.has_edge(&cluster.border_left[1], &cluster.border_left[2], None));
        assert!(g.has_edge(&cluster.border_right[1], &cluster.border_right[2], None));
        assert_eq!(g.edges().len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_cluster_from_rank_zero_keeps_its_first_dummies_at_index_zero() {
        let mut g = compound();
        with_cluster(&mut g, "sg", "child", 0, 1);
        add_border_segments(&mut g);
        let cluster = g.node("sg").unwrap();
        assert_eq!(cluster.border_left.len(), 2);
        assert_side(&g, &cluster.border_left[0], BorderType::Left, 0, "sg");
        assert_side(&g, &cluster.border_right[0], BorderType::Right, 0, "sg");
        assert!(g.has_edge(&cluster.border_left[0], &cluster.border_left[1], None));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
    #[test]
    fn a_side_of_a_cluster_without_a_label_is_kept_in_no_list() {
        let mut g = compound();
        add_side(&mut g, "sg", BorderType::Left, "_bl", 1);
        add_side(&mut g, "sg", BorderType::Left, "_bl", 2);
        assert!(g.node("sg").is_none());
        let dummies = g.children(Some("sg"));
        assert_eq!(dummies.len(), 2);
        assert_side(&g, &dummies[0], BorderType::Left, 1, "sg");
        assert_side(&g, &dummies[1], BorderType::Left, 2, "sg");
        assert_eq!(g.edges(), Vec::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn nested_clusters_each_get_their_own_sides() {
        let mut g = compound();
        with_cluster(&mut g, "sg1", "child1", 1, 1);
        with_cluster(&mut g, "sg2", "child2", 1, 1);
        g.set_parent("sg2", Some("sg1"));
        add_border_segments(&mut g);
        for cluster in ["sg1", "sg2"] {
            let label = g.node(cluster).unwrap();
            assert_side(&g, &label.border_left[1], BorderType::Left, 1, cluster);
            assert_side(&g, &label.border_right[1], BorderType::Right, 1, cluster);
        }
    }
}
