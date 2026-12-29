// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/order/cross_count.rs`; changed by atomos: onto
//! the typed working graph, the pairs of ranks summed by iterators, the weight
//! widened by `i64::from`, the count's cast said with its reason, and names in
//! words.
//!
//! The weighted number of crossings of a layering: for each two ranks that
//! follow each other, every pair of edges between them that cross, counted
//! by the product of their weights. Counted with Barth, Juenger and Mutzel's
//! accumulator tree ("Simple and Efficient Bilayer Cross Counting", 2002),
//! in O(e log n) for e edges between ranks of n nodes.

use std::collections::BTreeMap;

use crate::layered::labels::LayoutGraph;

/// The weighted crossings of `layering`, the nodes of each rank in their
/// order, over the edges of `g`.
pub(crate) fn cross_count(g: &LayoutGraph, layering: &[Vec<String>]) -> usize {
    layering
        .iter()
        .zip(layering.iter().skip(1))
        .map(|(north, south)| two_layer_cross_count(g, north, south))
        .sum()
}

/// The weighted crossings of the edges from `north_layer` to
/// `south_layer`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an edge's weight is at least 0 and a figure's crossings stay far below usize's bound, so the product is a count"
)]
fn two_layer_cross_count(g: &LayoutGraph, north_layer: &[String], south_layer: &[String]) -> usize {
    let south_place: BTreeMap<&str, usize> = south_layer
        .iter()
        .enumerate()
        .map(|(place, v)| (v.as_str(), place))
        .collect();
    // Each north node's edges in its order, each by its south end's place
    // and its weight.
    let mut south_entries: Vec<(usize, i32)> = Vec::new();
    for v in north_layer {
        let mut entries: Vec<(usize, i32)> = g
            .out_edges(v, None)
            .unwrap_or_default()
            .iter()
            .filter_map(|edge| {
                let place = south_place.get(edge.w.as_str())?;
                // An edge without a label weighs 1, as in dagre.
                let weight = g.edge_by_obj(edge).map_or(1, |label| label.weight);
                Some((*place, weight))
            })
            .collect();
        entries.sort_by_key(|&(place, _)| place);
        south_entries.extend(entries);
    }
    if south_layer.is_empty() {
        return 0;
    }
    // The accumulator tree: its leaves the south places, its inner nodes
    // the sums below them.
    let mut first_index: usize = 1;
    while first_index < south_layer.len() {
        first_index <<= 1;
    }
    let tree_size = 2 * first_index - 1;
    first_index -= 1;
    let mut tree = vec![0_i64; tree_size];
    let mut crossings: usize = 0;
    for &(place, weight) in &south_entries {
        let weight = i64::from(weight);
        let mut index = place + first_index;
        tree[index] += weight;
        let mut weight_sum: i64 = 0;
        while index > 0 {
            if !index.is_multiple_of(2) {
                // A left child: the edges to its right sibling cross this one.
                weight_sum += tree[index + 1];
            }
            index = (index - 1) >> 1;
            tree[index] += weight;
        }
        crossings += (weight * weight_sum) as usize;
    }
    crossings
}

#[cfg(test)]
mod tests {
    use super::cross_count;
    use crate::layered::order::tests::{layout_graph, plain_edge, strings, weighted_edge};

    fn layering(ranks: &[&[&str]]) -> Vec<Vec<String>> {
        ranks.iter().copied().map(strings).collect()
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn an_empty_layering_has_no_crossing() {
        assert_eq!(cross_count(&layout_graph(), &[]), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn parallel_edges_do_not_cross() {
        let mut g = layout_graph();
        plain_edge(&mut g, "a", "c");
        plain_edge(&mut g, "b", "d");
        assert_eq!(cross_count(&g, &layering(&[&["a", "b"], &["c", "d"]])), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn two_edges_that_swap_sides_cross_once() {
        let mut g = layout_graph();
        plain_edge(&mut g, "a", "d");
        plain_edge(&mut g, "b", "c");
        assert_eq!(cross_count(&g, &layering(&[&["a", "b"], &["c", "d"]])), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_crossing_counts_by_the_product_of_its_edges_weights() {
        let mut g = layout_graph();
        weighted_edge(&mut g, "a1", "b1", 2);
        weighted_edge(&mut g, "a2", "b2", 3);
        assert_eq!(
            cross_count(&g, &layering(&[&["a1", "a2"], &["b2", "b1"]])),
            6
        );
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn crossings_of_every_pair_of_ranks_add_up() {
        let mut g = layout_graph();
        plain_edge(&mut g, "a1", "b1");
        plain_edge(&mut g, "b1", "c1");
        plain_edge(&mut g, "a2", "b2");
        plain_edge(&mut g, "b2", "c2");
        let ranks = layering(&[&["a1", "a2"], &["b2", "b1"], &["c1", "c2"]]);
        assert_eq!(cross_count(&g, &ranks), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: scenario. Oracle: reference.
    #[test]
    fn a_reordering_of_dagre_graph_one_removes_its_crossing() {
        let mut g = layout_graph();
        for (v, w) in [
            ("a", "b"),
            ("b", "c"),
            ("d", "e"),
            ("e", "c"),
            ("a", "f"),
            ("f", "i"),
            ("a", "e"),
        ] {
            plain_edge(&mut g, v, w);
        }
        let first = layering(&[&["a", "d"], &["b", "e", "f"], &["c", "i"]]);
        assert_eq!(cross_count(&g, &first), 1);
        let second = layering(&[&["d", "a"], &["e", "b", "f"], &["c", "i"]]);
        assert_eq!(cross_count(&g, &second), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: reference.
    #[test]
    fn edges_to_nodes_outside_the_south_rank_and_an_empty_south_rank_count_nothing() {
        let mut g = layout_graph();
        plain_edge(&mut g, "a", "elsewhere");
        assert_eq!(cross_count(&g, &layering(&[&["a"], &["b"]])), 0);
        assert_eq!(cross_count(&g, &layering(&[&["a"], &[]])), 0);
    }
}
