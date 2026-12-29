// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/resolve_conflicts.rs`; changed by atomos:
//! the barycentres compared by a match in place of `unwrap`s, the two entries'
//! weighted sums by one loop, the weights widened by `f64::from`, and names in
//! words (`take_in_order`).
//!
//! Where the barycentres of a rank's nodes would put them against the
//! constraints of the clusters they belong to, the nodes are joined: a node
//! that must come before another but whose barycentre is not smaller is
//! merged with it into one entry, its nodes kept in the constraint's order
//! and its barycentre their weighted mean. Forster's "A Fast and Simple
//! Heuristic for Constrained Two-Level Crossing Reduction" (2004): the
//! constraint graph is walked in topological order, each entry taking in
//! the predecessors that violate it.

use std::collections::BTreeMap;

use super::barycentre::BarycentreEntry;
use crate::layered::graph::Graph;

/// A group of nodes kept together, with the place of its first entry and
/// its barycentre and weight.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedEntry {
    /// Its nodes, in the order they must keep.
    pub(crate) vs: Vec<String>,
    /// The smallest place among the entries merged into it.
    pub(crate) i: usize,
    /// The weighted mean of its nodes' barycentres, where any has one.
    pub(crate) barycentre: Option<f64>,
    /// The sum of its nodes' weights, where any has one.
    pub(crate) weight: Option<i32>,
}

/// An entry while conflicts are resolved: a [`ResolvedEntry`] with its
/// place in the constraint graph.
struct MappedEntry {
    /// How many constraint predecessors are not yet taken.
    indegree: usize,
    /// The entries that must come before it, by their index.
    in_entries: Vec<usize>,
    /// The entries that must come after it, by their index.
    out_entries: Vec<usize>,
    vs: Vec<String>,
    i: usize,
    barycentre: Option<f64>,
    weight: Option<i32>,
    /// Whether it was merged into another entry.
    merged: bool,
}

/// The entries of `entries` with every conflict against the constraint
/// graph `cg` resolved: each entry that must come before another but whose
/// barycentre is missing or not smaller merged into it, in the order the
/// constraint graph is walked. Constraints between nodes that have no entry
/// are ignored.
pub(crate) fn resolve_conflicts(
    entries: &[BarycentreEntry],
    cg: &Graph<(), ()>,
) -> Vec<ResolvedEntry> {
    let mut mapped: BTreeMap<String, usize> = BTreeMap::new();
    let mut all_entries: Vec<MappedEntry> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        all_entries.push(MappedEntry {
            indegree: 0,
            in_entries: Vec::new(),
            out_entries: Vec::new(),
            vs: vec![entry.v.clone()],
            i,
            barycentre: entry.barycentre,
            weight: entry.weight,
            merged: false,
        });
        mapped.insert(entry.v.clone(), i);
    }
    for edge in cg.edges() {
        if let (Some(&from), Some(&to)) = (mapped.get(&edge.v), mapped.get(&edge.w)) {
            all_entries[to].indegree += 1;
            all_entries[from].out_entries.push(to);
            // The predecessor is recorded here and again when it is taken
            // (below), so each predecessor is looked at twice, as dagre does;
            // the second look meets it merged, or judges it again against
            // the entry's barycentre as it is then. Whether dagre.js looks
            // once is not read here; none of its reference layouts tells
            // the two apart.
            all_entries[to].in_entries.push(from);
        }
    }
    let mut sources: Vec<usize> = all_entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.indegree == 0)
        .map(|(index, _)| index)
        .collect();
    take_in_order(&mut all_entries, &mut sources)
}

/// Walks the constraint graph from `sources`, merging each entry's
/// violating predecessors into it: the entries left, in the order they were
/// taken.
fn take_in_order(entries: &mut [MappedEntry], sources: &mut Vec<usize>) -> Vec<ResolvedEntry> {
    let mut taken: Vec<usize> = Vec::new();
    while let Some(v_index) = sources.pop() {
        taken.push(v_index);
        let in_entries = entries[v_index].in_entries.clone();
        for &u_index in in_entries.iter().rev() {
            if entries[u_index].merged {
                continue;
            }
            let violates = match (entries[u_index].barycentre, entries[v_index].barycentre) {
                (Some(before), Some(after)) => before >= after,
                _ => true,
            };
            if violates {
                merge_entries(entries, v_index, u_index);
            }
        }
        let out_entries = entries[v_index].out_entries.clone();
        for &w_index in &out_entries {
            entries[w_index].in_entries.push(v_index);
            entries[w_index].indegree -= 1;
            if entries[w_index].indegree == 0 {
                sources.push(w_index);
            }
        }
    }
    taken
        .iter()
        .filter(|&&index| !entries[index].merged)
        .map(|&index| {
            let entry = &entries[index];
            ResolvedEntry {
                vs: entry.vs.clone(),
                i: entry.i,
                barycentre: entry.barycentre,
                weight: entry.weight,
            }
        })
        .collect()
}

/// Merges entry `source` into entry `target`: its nodes before the
/// target's, the barycentre the mean weighted by the weights that are
/// positive, and the smaller place of the two.
fn merge_entries(entries: &mut [MappedEntry], target: usize, source: usize) {
    let mut sum = 0.0_f64;
    let mut weight = 0_i32;
    for index in [target, source] {
        if let Some(entry_weight) = entries[index].weight
            && entry_weight > 0
        {
            // A positive weight comes with a barycentre (`barycentre`).
            sum += entries[index].barycentre.unwrap_or(0.0) * f64::from(entry_weight);
            weight += entry_weight;
        }
    }
    let mut vs = entries[source].vs.clone();
    vs.append(&mut entries[target].vs);
    entries[target].vs = vs;
    if weight > 0 {
        entries[target].barycentre = Some(sum / f64::from(weight));
        entries[target].weight = Some(weight);
    }
    entries[target].i = entries[target].i.min(entries[source].i);
    entries[source].merged = true;
}

#[cfg(test)]
mod tests {
    use super::{BarycentreEntry, Graph, ResolvedEntry, resolve_conflicts};
    use crate::layered::order::tests::barycentre_entry;

    /// The entries in the order of their first nodes.
    fn by_first_node(mut entries: Vec<ResolvedEntry>) -> Vec<ResolvedEntry> {
        entries.sort_by(|a, b| a.vs[0].cmp(&b.vs[0]));
        entries
    }

    fn summary(entry: &ResolvedEntry) -> (Vec<&str>, Option<f64>, Option<i32>) {
        (
            entry.vs.iter().map(String::as_str).collect(),
            entry.barycentre,
            entry.weight,
        )
    }

    fn a_before_b() -> Vec<BarycentreEntry> {
        vec![
            barycentre_entry("a", Some(2.0), Some(3)),
            barycentre_entry("b", Some(1.0), Some(2)),
        ]
    }

    /// The nodes with the barycentres 4, 3, 2 and 1 in turn, each of weight 1.
    fn descending(nodes: &[&str]) -> Vec<BarycentreEntry> {
        nodes
            .iter()
            .zip([4.0, 3.0, 2.0, 1.0])
            .map(|(v, barycentre)| barycentre_entry(v, Some(barycentre), Some(1)))
            .collect()
    }

    fn place(entry: &ResolvedEntry, v: &str) -> usize {
        entry.vs.iter().position(|kept| kept == v).unwrap()
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn entries_without_constraints_come_back_unchanged() {
        let result = by_first_node(resolve_conflicts(&a_before_b(), &Graph::new()));
        assert_eq!(result.len(), 2);
        assert_eq!(summary(&result[0]), (vec!["a"], Some(2.0), Some(3)));
        assert_eq!(summary(&result[1]), (vec!["b"], Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn entries_whose_constraint_holds_come_back_unchanged() {
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("b", "a", None, None);
        let result = by_first_node(resolve_conflicts(&a_before_b(), &cg));
        assert_eq!(result.len(), 2);
        assert_eq!(summary(&result[0]), (vec!["a"], Some(2.0), Some(3)));
        assert_eq!(summary(&result[1]), (vec!["b"], Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_violated_constraint_merges_its_two_entries() {
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("a", "b", None, None);
        let result = resolve_conflicts(&a_before_b(), &cg);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].vs, ["a", "b"]);
        let expected = (3.0 * 2.0 + 2.0 * 1.0) / (3.0 + 2.0);
        assert!((result[0].barycentre.unwrap() - expected).abs() < 1e-9);
        assert_eq!(result[0].weight, Some(5));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn a_chain_of_violated_constraints_merges_into_one_entry() {
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_path(&["a", "b", "c", "d"], None);
        let result = resolve_conflicts(&descending(&["a", "b", "c", "d"]), &cg);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].vs, ["a", "b", "c", "d"]);
        assert!((result[0].barycentre.unwrap() - 2.5).abs() < 1e-9);
        assert_eq!(result[0].weight, Some(4));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn two_constraints_on_one_target_keep_it_after_both() {
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("a", "c", None, None);
        cg.set_edge("b", "c", None, None);
        let result = resolve_conflicts(&descending(&["a", "b", "c"]), &cg);
        assert_eq!(result.len(), 1);
        let entry = &result[0];
        assert!(place(entry, "c") > place(entry, "a"));
        assert!(place(entry, "c") > place(entry, "b"));
        assert!((entry.barycentre.unwrap() - 3.0).abs() < 1e-9);
        assert_eq!(entry.weight, Some(3));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn constraints_through_several_targets_keep_every_order() {
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("a", "c", None, None);
        cg.set_edge("a", "d", None, None);
        cg.set_edge("b", "c", None, None);
        cg.set_edge("c", "d", None, None);
        let result = resolve_conflicts(&descending(&["a", "b", "c", "d"]), &cg);
        assert_eq!(result.len(), 1);
        let entry = &result[0];
        assert!(place(entry, "c") > place(entry, "a"));
        assert!(place(entry, "c") > place(entry, "b"));
        assert!(place(entry, "d") > place(entry, "c"));
        assert!((entry.barycentre.unwrap() - 2.5).abs() < 1e-9);
        assert_eq!(entry.weight, Some(4));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_without_barycentre_or_constraint_is_left_alone() {
        let input = vec![
            barycentre_entry("a", None, None),
            barycentre_entry("b", Some(1.0), Some(2)),
        ];
        let result = by_first_node(resolve_conflicts(&input, &Graph::new()));
        assert_eq!(result.len(), 2);
        assert_eq!(summary(&result[0]), (vec!["a"], None, None));
        assert_eq!(summary(&result[1]), (vec!["b"], Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_missing_barycentre_before_a_constraint_always_violates_it() {
        let input = vec![
            barycentre_entry("a", None, None),
            barycentre_entry("b", Some(1.0), Some(2)),
        ];
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("a", "b", None, None);
        let result = resolve_conflicts(&input, &cg);
        assert_eq!(result.len(), 1);
        assert_eq!(summary(&result[0]), (vec!["a", "b"], Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_missing_barycentre_after_a_constraint_always_violates_it() {
        let input = vec![
            barycentre_entry("a", None, None),
            barycentre_entry("b", Some(1.0), Some(2)),
        ];
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("b", "a", None, None);
        let result = resolve_conflicts(&input, &cg);
        assert_eq!(result.len(), 1);
        assert_eq!(summary(&result[0]), (vec!["b", "a"], Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn constraints_between_nodes_without_entries_are_ignored() {
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("c", "d", None, None);
        let result = by_first_node(resolve_conflicts(&a_before_b(), &cg));
        assert_eq!(result.len(), 2);
        assert_eq!(summary(&result[0]), (vec!["a"], Some(2.0), Some(3)));
        assert_eq!(summary(&result[1]), (vec!["b"], Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn merging_entries_of_no_weight_keeps_the_target_barycentre_and_the_smaller_place() {
        let input = vec![
            barycentre_entry("a", None, Some(0)),
            barycentre_entry("b", Some(4.0), Some(0)),
        ];
        let mut cg: Graph<(), ()> = Graph::new();
        cg.set_edge("a", "b", None, None);
        let result = resolve_conflicts(&input, &cg);
        assert_eq!(result.len(), 1);
        assert_eq!(summary(&result[0]), (vec!["a", "b"], Some(4.0), Some(0)));
        assert_eq!(result[0].i, 0);
    }
}
