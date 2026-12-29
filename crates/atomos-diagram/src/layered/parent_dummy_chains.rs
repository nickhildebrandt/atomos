// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/parent_dummy_chains.rs`; changed by atomos:
//! onto the typed working graph and its typed label, the path walked by `get`
//! in place of an index past its end, a postorder number's containment one
//! method (`Postorder::holds`), and names in words.
//!
//! The clusters a long edge's dummies belong to. A long edge between nodes
//! of different clusters climbs out of its tail's clusters and down into its
//! head's; each dummy of its chain is put into the innermost cluster on that
//! way whose ranks hold the dummy's rank, so that ordering keeps the dummies
//! inside the clusters the edge passes through and outside the others.
//!
//! The way runs from the tail through its ancestors up to the lowest common
//! ancestor of tail and head, then down through the head's ancestors. The
//! common ancestor is found by a postorder numbering of the cluster tree:
//! a node lies below another exactly where its interval of numbers lies in
//! the other's.

use std::collections::BTreeMap;

use super::labels::LayoutGraph;

/// A node's place in the postorder of the cluster tree: the lowest number
/// below it, and its own.
#[derive(Debug, Clone, Copy)]
struct Postorder {
    /// The number of the first node of its subtree.
    low: usize,
    /// Its own number, the highest of its subtree.
    lim: usize,
}

impl Postorder {
    /// Whether this node's subtree holds every number from `low` to `lim`.
    fn holds(self, low: usize, lim: usize) -> bool {
        self.low <= low && lim <= self.lim
    }
}

/// The way from a tail up to its lowest common ancestor with a head and
/// down to the head: each node on it by name, the top of the graph as
/// `None`.
#[derive(Debug)]
struct Way {
    /// The tail's ancestors up to and with the common ancestor, then the
    /// head's ancestors below it, from the top down.
    path: Vec<Option<String>>,
    /// The lowest common ancestor, `None` where it is the top.
    lca: Option<String>,
}

/// Puts every dummy of every chain the graph's label names into the
/// innermost cluster its edge passes through on the dummy's rank.
pub(crate) fn parent_dummy_chains(g: &mut LayoutGraph) {
    let chains = g.graph_label().dummy_chains.clone();
    if chains.is_empty() {
        return;
    }
    let numbers = postorder(g);
    for start in &chains {
        let Some(edge) = g.node(start).and_then(|node| node.edge_obj.clone()) else {
            continue;
        };
        let Way { path, lca } = find_path(g, &numbers, &edge.v, &edge.w);
        let mut at = 0;
        let mut ascending = true;
        let mut v = start.clone();
        while v != edge.w {
            // `v` is the chain's start or a successor of a node of `g`: a
            // node of `g`, with its rank.
            let rank = g.node(&v).and_then(|node| node.rank).unwrap_or(0);
            if ascending {
                // Up through the tail's clusters while each ends above the
                // dummy's rank; the common ancestor holds every rank of the
                // chain, so the climb stops there at the latest.
                while path.get(at).is_some_and(|step| {
                    *step != lca
                        && step
                            .as_deref()
                            .and_then(|cluster| g.node(cluster))
                            .is_none_or(|cluster| cluster.max_rank.unwrap_or(0) < rank)
                }) {
                    at += 1;
                }
                ascending = path.get(at) != Some(&lca);
            }
            if !ascending {
                // Down through the head's clusters while the next begins at
                // or above the dummy's rank.
                while path
                    .get(at + 1)
                    .and_then(Option::as_deref)
                    .and_then(|cluster| g.node(cluster))
                    .is_some_and(|cluster| cluster.min_rank.unwrap_or(0) <= rank)
                {
                    at += 1;
                }
            }
            if let Some(Some(cluster)) = path.get(at) {
                g.set_parent(&v, Some(cluster));
            }
            let Some(next) = g
                .successors(&v)
                .and_then(|successors| successors.into_iter().next())
            else {
                break;
            };
            v = next;
        }
    }
}

/// Numbers every node of the cluster tree of `g` in postorder.
fn postorder(g: &LayoutGraph) -> BTreeMap<String, Postorder> {
    let mut numbers = BTreeMap::new();
    let mut lim = 0;
    for root in g.children(None) {
        number(g, &root, &mut lim, &mut numbers);
    }
    numbers
}

/// Numbers `v`'s subtree in postorder, from `lim` on.
fn number(g: &LayoutGraph, v: &str, lim: &mut usize, numbers: &mut BTreeMap<String, Postorder>) {
    let low = *lim;
    for child in g.children(Some(v)) {
        number(g, &child, lim, numbers);
    }
    numbers.insert(v.to_owned(), Postorder { low, lim: *lim });
    *lim += 1;
}

/// The way from `v` up to its lowest common ancestor with `w` and down to
/// `w`, by the postorder `numbers` of `g`'s cluster tree.
fn find_path(g: &LayoutGraph, numbers: &BTreeMap<String, Postorder>, v: &str, w: &str) -> Way {
    // Every node is numbered, as the cluster tree holds every node.
    let of = |node: &str| numbers.get(node).copied();
    let low = of(v)
        .map_or(0, |number| number.low)
        .min(of(w).map_or(0, |number| number.low));
    let lim = of(v)
        .map_or(0, |number| number.lim)
        .max(of(w).map_or(0, |number| number.lim));

    let mut path = Vec::new();
    let mut current = v.to_owned();
    let lca = loop {
        let parent = g.parent(&current).map(str::to_owned);
        path.push(parent.clone());
        match parent {
            Some(cluster) if of(&cluster).is_some_and(|number| !number.holds(low, lim)) => {
                current = cluster;
            }
            reached => break reached,
        }
    };

    let mut below = Vec::new();
    let mut current = w.to_owned();
    while let Some(cluster) = g.parent(&current).map(str::to_owned)
        && Some(&cluster) != lca.as_ref()
    {
        below.push(Some(cluster.clone()));
        current = cluster;
    }
    path.extend(below.into_iter().rev());
    Way { path, lca }
}

#[cfg(test)]
mod tests {
    use super::parent_dummy_chains;
    use crate::layered::graph::{Edge, GraphOptions};
    use crate::layered::labels::{Dummy, EdgeLabel, LayoutGraph, NodeLabel};

    /// A compound graph with nodes `a` and `b` and no edge yet.
    fn graph() -> LayoutGraph {
        let mut g = LayoutGraph::with_options(GraphOptions {
            directed: true,
            multigraph: false,
            compound: true,
        });
        g.set_node("a", Some(NodeLabel::default()));
        g.set_node("b", Some(NodeLabel::default()));
        g
    }

    /// Makes `cluster` the parent of `member` and gives it the ranks from
    /// `min` to `max`.
    fn cluster(g: &mut LayoutGraph, member: &str, cluster: &str, min: i32, max: i32) {
        g.set_parent(member, Some(cluster));
        let label = NodeLabel {
            min_rank: Some(min),
            max_rank: Some(max),
            ..NodeLabel::default()
        };
        g.set_node(cluster, Some(label));
    }

    /// The chain from `a` to `b` through the dummies `d1`, `d2`, ... on the
    /// `ranks` given, named in the graph's label, and laid out.
    fn chain(g: &mut LayoutGraph, ranks: &[i32]) {
        let mut path = vec!["a".to_owned()];
        for (index, rank) in ranks.iter().enumerate() {
            let name = format!("d{}", index + 1);
            let dummy = NodeLabel {
                rank: Some(*rank),
                dummy: Some(Dummy::Edge),
                edge_obj: (index == 0).then(|| Edge::new("a", "b")),
                ..NodeLabel::default()
            };
            g.set_node(name.as_str(), Some(dummy));
            path.push(name);
        }
        path.push("b".to_owned());
        g.graph_label_mut().dummy_chains = vec!["d1".to_owned()];
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        g.set_path(&path, Some(EdgeLabel::default()));
        parent_dummy_chains(g);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_dummy_between_two_nodes_at_the_top_stays_at_the_top() {
        let mut g = graph();
        chain(&mut g, &[1]);
        assert_eq!(g.parent("d1"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_first_dummy_takes_the_tails_cluster_while_it_holds_its_rank() {
        let mut g = graph();
        cluster(&mut g, "a", "sg1", 0, 2);
        chain(&mut g, &[2]);
        assert_eq!(g.parent("d1"), Some("sg1"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_dummy_takes_the_heads_cluster_where_the_tail_is_at_the_top() {
        let mut g = graph();
        cluster(&mut g, "b", "sg1", 1, 3);
        chain(&mut g, &[1]);
        assert_eq!(g.parent("d1"), Some("sg1"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_long_chain_leaves_the_tails_cluster_below_its_last_rank() {
        let mut g = graph();
        cluster(&mut g, "a", "sg1", 0, 2);
        chain(&mut g, &[2, 3, 4]);
        assert_eq!(g.parent("d1"), Some("sg1"));
        assert_eq!(g.parent("d2"), None);
        assert_eq!(g.parent("d3"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_long_chain_enters_the_heads_cluster_at_its_first_rank() {
        let mut g = graph();
        cluster(&mut g, "b", "sg1", 3, 5);
        chain(&mut g, &[1, 2, 3]);
        assert_eq!(g.parent("d1"), None);
        assert_eq!(g.parent("d2"), None);
        assert_eq!(g.parent("d3"), Some("sg1"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn a_chain_climbs_out_of_nested_clusters_and_down_into_others() {
        let mut g = graph();
        cluster(&mut g, "a", "sg2", 1, 3);
        cluster(&mut g, "sg2", "sg1", 0, 4);
        cluster(&mut g, "b", "sg4", 7, 9);
        cluster(&mut g, "sg4", "sg3", 6, 10);
        chain(&mut g, &[3, 4, 5, 6, 7]);
        assert_eq!(g.parent("d1"), Some("sg2"));
        assert_eq!(g.parent("d2"), Some("sg1"));
        assert_eq!(g.parent("d3"), None);
        assert_eq!(g.parent("d4"), Some("sg3"));
        assert_eq!(g.parent("d5"), Some("sg4"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_dummy_on_ranks_two_clusters_share_stays_in_the_tails() {
        let mut g = graph();
        cluster(&mut g, "a", "sg1", 0, 3);
        cluster(&mut g, "b", "sg2", 2, 6);
        chain(&mut g, &[2, 3, 4]);
        assert_eq!(g.parent("d1"), Some("sg1"));
        assert_eq!(g.parent("d2"), Some("sg1"));
        assert_eq!(g.parent("d3"), Some("sg2"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_chain_into_a_cluster_below_the_common_one_enters_it() {
        let mut g = graph();
        cluster(&mut g, "a", "sg1", 0, 6);
        cluster(&mut g, "b", "sg2", 3, 5);
        cluster(&mut g, "sg2", "sg1", 0, 6);
        chain(&mut g, &[2, 3]);
        assert_eq!(g.parent("d1"), Some("sg1"));
        assert_eq!(g.parent("d2"), Some("sg2"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_chain_out_of_a_cluster_below_the_common_one_leaves_it() {
        let mut g = graph();
        cluster(&mut g, "a", "sg2", 1, 3);
        cluster(&mut g, "sg2", "sg1", 0, 6);
        cluster(&mut g, "b", "sg1", 0, 6);
        chain(&mut g, &[3, 4]);
        assert_eq!(g.parent("d1"), Some("sg2"));
        assert_eq!(g.parent("d2"), Some("sg1"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    fn a_graph_without_chains_is_left_as_it_is() {
        let mut g = graph();
        cluster(&mut g, "a", "sg1", 0, 2);
        g.set_node("d1", Some(NodeLabel::default()));
        parent_dummy_chains(&mut g);
        assert_eq!(g.parent("d1"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
    #[test]
    fn a_chain_start_that_carries_no_edge_is_passed_over() {
        let mut g = graph();
        cluster(&mut g, "a", "sg1", 0, 2);
        g.set_node("d1", Some(NodeLabel::default()));
        g.set_path(&["a", "d1", "b"], Some(EdgeLabel::default()));
        g.graph_label_mut().dummy_chains = vec!["missing".to_owned(), "d1".to_owned()];
        parent_dummy_chains(&mut g);
        assert_eq!(g.parent("d1"), None);
        assert!(!g.has_node("missing"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    fn a_chain_ends_at_a_dummy_no_edge_leaves() {
        let mut g = graph();
        cluster(&mut g, "a", "sg1", 0, 2);
        chain(&mut g, &[1]);
        g.remove_edge("d1", "b", None);
        g.set_parent("d1", None);
        parent_dummy_chains(&mut g);
        assert_eq!(g.parent("d1"), Some("sg1"));
    }
}
