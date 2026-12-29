// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/sort.rs`; changed by atomos: each entry's
//! barycentre and weight taken with it when sorted in place of six `unwrap`s --
//! an entry with a barycentre but no weight kept in place --, the comparison by
//! `partial_cmp`, the weights widened by `f64::from`, and the entries kept in
//! place taken by `Vec::pop_if`.
//!
//! The order of a rank's entries: those with a barycentre sorted by it,
//! ties broken by their former places -- the left one first, or the right
//! one where the sweep is biased right --, and those without one kept at
//! their former places among them. The order's own barycentre is the mean
//! of its entries' weighted by their weights, which a cluster's entry is
//! sorted by in turn.

use std::cmp::Ordering;

use super::conflicts::ResolvedEntry;

/// The nodes of a rank in their order, with the order's barycentre and
/// weight where any entry had one.
#[derive(Debug, Clone)]
pub(crate) struct SortResult {
    /// The nodes, in order.
    pub(crate) vs: Vec<String>,
    /// The weighted mean of the sorted entries' barycentres.
    pub(crate) barycentre: Option<f64>,
    /// The sum of the sorted entries' weights.
    pub(crate) weight: Option<i32>,
}

/// The nodes of `entries` in order: the entries with a barycentre sorted
/// by it, ties by place, to the right first where `bias_right` holds; the
/// others each at its former place `i`, counted in nodes.
pub(crate) fn sort(entries: &[ResolvedEntry], bias_right: bool) -> SortResult {
    // An entry has a barycentre exactly where it has a positive weight
    // (`barycentre`, `resolve_conflicts`), so the sorted ones carry both.
    let mut sortable: Vec<(f64, i32, &ResolvedEntry)> = Vec::new();
    let mut unsortable: Vec<&ResolvedEntry> = Vec::new();
    for entry in entries {
        match (entry.barycentre, entry.weight) {
            (Some(barycentre), Some(weight)) => sortable.push((barycentre, weight, entry)),
            _ => unsortable.push(entry),
        }
    }
    // Descending, so that the entry of the smallest place is popped first.
    unsortable.sort_by_key(|entry| std::cmp::Reverse(entry.i));
    sortable.sort_by(|(a_barycentre, _, a), (b_barycentre, _, b)| {
        match a_barycentre.partial_cmp(b_barycentre) {
            Some(Ordering::Less) => Ordering::Less,
            Some(Ordering::Greater) => Ordering::Greater,
            _ if bias_right => b.i.cmp(&a.i),
            _ => a.i.cmp(&b.i),
        }
    });
    let mut vs: Vec<Vec<String>> = Vec::new();
    let mut sum = 0.0_f64;
    let mut weight = 0_i32;
    let mut vs_index: usize = 0;
    consume_unsortable(&mut vs, &mut unsortable, &mut vs_index);
    for (entry_barycentre, entry_weight, entry) in &sortable {
        vs_index += entry.vs.len();
        vs.push(entry.vs.clone());
        sum += entry_barycentre * f64::from(*entry_weight);
        weight += entry_weight;
        consume_unsortable(&mut vs, &mut unsortable, &mut vs_index);
    }
    SortResult {
        vs: vs.into_iter().flatten().collect(),
        barycentre: (weight > 0).then(|| sum / f64::from(weight)),
        weight: (weight > 0).then_some(weight),
    }
}

/// Places each entry of `unsortable` whose former place is at most `index`,
/// smallest first, counting each as one node.
fn consume_unsortable(
    vs: &mut Vec<Vec<String>>,
    unsortable: &mut Vec<&ResolvedEntry>,
    index: &mut usize,
) {
    while let Some(entry) = unsortable.pop_if(|last| last.i <= *index) {
        vs.push(entry.vs.clone());
        *index += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{ResolvedEntry, sort};
    use crate::layered::order::tests::resolved_entry;

    fn single(v: &str, i: usize, barycentre: Option<f64>, weight: Option<i32>) -> ResolvedEntry {
        resolved_entry(&[v], i, barycentre, weight)
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn entries_are_sorted_by_their_barycentres() {
        let input = [
            single("a", 0, Some(2.0), Some(3)),
            single("b", 1, Some(1.0), Some(2)),
        ];
        let result = sort(&input, false);
        assert_eq!(result.vs, ["b", "a"]);
        assert!((result.barycentre.unwrap() - 8.0 / 5.0).abs() < 1e-9);
        assert_eq!(result.weight, Some(5));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_entry_of_several_nodes_keeps_them_together() {
        let input = [
            resolved_entry(&["a", "c", "d"], 0, Some(2.0), Some(3)),
            single("b", 1, Some(1.0), Some(2)),
        ];
        let result = sort(&input, false);
        assert_eq!(result.vs, ["b", "a", "c", "d"]);
        assert!((result.barycentre.unwrap() - 8.0 / 5.0).abs() < 1e-9);
        assert_eq!(result.weight, Some(5));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_tie_keeps_the_left_entry_first_by_default() {
        let input = [
            single("a", 0, Some(1.0), Some(1)),
            single("b", 1, Some(1.0), Some(1)),
        ];
        let result = sort(&input, false);
        assert_eq!(result.vs, ["a", "b"]);
        assert_eq!((result.barycentre, result.weight), (Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_tie_puts_the_right_entry_first_when_biased_right() {
        let input = [
            single("a", 0, Some(1.0), Some(1)),
            single("b", 1, Some(1.0), Some(1)),
        ];
        let result = sort(&input, true);
        assert_eq!(result.vs, ["b", "a"]);
        assert_eq!((result.barycentre, result.weight), (Some(1.0), Some(2)));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_entry_without_barycentre_keeps_its_place() {
        let input = [
            single("a", 0, Some(2.0), Some(1)),
            single("b", 1, Some(6.0), Some(1)),
            single("c", 2, None, None),
            single("d", 3, Some(3.0), Some(1)),
        ];
        let result = sort(&input, false);
        assert_eq!(result.vs, ["a", "d", "c", "b"]);
        assert!((result.barycentre.unwrap() - 11.0 / 3.0).abs() < 1e-9);
        assert_eq!(result.weight, Some(3));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn entries_without_any_barycentre_come_in_their_former_places() {
        let input = [
            single("a", 0, None, None),
            single("b", 3, None, None),
            single("c", 2, None, None),
            single("d", 1, None, None),
        ];
        let result = sort(&input, false);
        assert_eq!(result.vs, ["a", "d", "c", "b"]);
        assert!(result.barycentre.is_none());
        assert!(result.weight.is_none());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn a_barycentre_of_zero_is_a_barycentre() {
        let input = [
            single("a", 0, Some(0.0), Some(1)),
            single("b", 3, None, None),
            single("c", 2, None, None),
            single("d", 1, None, None),
        ];
        let result = sort(&input, false);
        assert_eq!(result.vs, ["a", "d", "c", "b"]);
        assert_eq!((result.barycentre, result.weight), (Some(0.0), Some(1)));
    }
}
