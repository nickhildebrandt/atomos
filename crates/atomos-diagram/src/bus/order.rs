// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The order of a site's buses, top to bottom: its provider lines first, in
//! their caller's order, for their lines rise to the Internet above; then
//! its own networks in the order that costs the drawing least.
//!
//! What an order costs is what it makes the drawing do that a reader has to
//! work out: every bus a machine's line passes on its way from the
//! machine's topmost bus down to another of its buses -- a crossing -- and
//! every bus that lies between the first and the last a router's bar joins
//! but ends short of the bar -- a gap in the bar's column. A machine on two
//! networks next to each other costs nothing: it stands between them.
//!
//! The search is exact up to [`EXHAUSTIVE`] networks of a site's own: every
//! permutation, in lexicographic order from the starting order (the
//! networks by VLAN, then by name), the first of the cheapest kept. Beyond
//! it, the permutations are too many (9! = 362,880 orders, each costed over
//! every machine), and the search is local: from the starting order, the
//! cheapest order one network moved elsewhere gives, taken while it is
//! cheaper, the first of equals kept -- deterministic, and never worse than
//! the order it starts from.

/// Up to how many networks of a site's own every order is tried: eight, at
/// most 8! = 40,320 orders.
pub(super) const EXHAUSTIVE: usize = 8;

/// What an order is costed by: the buses a machine's lines reach, or the
/// buses a router's bar joins, each by its network's index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Demand {
    /// A machine's networks, its lines going down from its topmost bus.
    Lines(Vec<usize>),
    /// A bar's networks.
    Bar(Vec<usize>),
}

/// What `order` costs: for each machine, the buses its lines pass below its
/// topmost; for each bar, the buses between its first and its last that it
/// does not join.
pub(super) fn cost(order: &[usize], demands: &[Demand]) -> usize {
    let mut place = vec![None; order.iter().copied().max().map_or(0, |most| most + 1)];
    for (position, network) in order.iter().enumerate() {
        place[*network] = Some(position);
    }
    costed(&place, demands)
}

/// What the order that puts each network at its `place` -- none where it is
/// no bus of the site -- costs for `demands`, counted without sorting: of a
/// machine's `count` buses, the lines from the topmost `low` to the others
/// pass `sum - low - (count - 1) * (low + 1)` buses, their positions' sum
/// less what each would be right below the topmost; a bar's gaps are the
/// buses from `low` to `high` it does not join.
fn costed(place: &[Option<usize>], demands: &[Demand]) -> usize {
    demands
        .iter()
        .map(|demand| {
            let networks = match demand {
                Demand::Lines(networks) | Demand::Bar(networks) => networks,
            };
            let (mut count, mut sum, mut low, mut high) = (0, 0, usize::MAX, 0);
            for position in networks
                .iter()
                .filter_map(|network| place.get(*network).copied().flatten())
            {
                count += 1;
                sum += position;
                low = low.min(position);
                high = high.max(position);
            }
            match demand {
                _ if count == 0 => 0,
                Demand::Lines(_) => sum - low - (count - 1) * (low + 1),
                Demand::Bar(_) => high - low + 1 - count,
            }
        })
        .sum()
}

/// The buses of a site top to bottom: `providers` as given, then `own` --
/// given in the starting order -- in the order of the least [`cost`] for
/// `demands`.
pub(super) fn order(providers: &[usize], own: &[usize], demands: &[Demand]) -> Vec<usize> {
    let whole = |own: &[usize]| -> Vec<usize> { providers.iter().chain(own).copied().collect() };
    let mut best = own.to_vec();
    let mut least = cost(&whole(&best), demands);
    if own.len() <= EXHAUSTIVE {
        // Every order as the ranks of the starting order permuted, each
        // costed with the providers' places kept and the own networks'
        // places set anew: nothing is allocated an order.
        let mut place = vec![None; whole(own).iter().copied().max().map_or(0, |most| most + 1)];
        for (position, network) in providers.iter().enumerate() {
            place[*network] = Some(position);
        }
        let mut ranks: Vec<usize> = (0..own.len()).collect();
        while next_permutation(&mut ranks) {
            for (offset, rank) in ranks.iter().enumerate() {
                place[own[*rank]] = Some(providers.len() + offset);
            }
            let spent = costed(&place, demands);
            if spent < least {
                least = spent;
                best = ranks.iter().map(|rank| own[*rank]).collect();
            }
        }
    } else {
        loop {
            let mut improved: Option<(usize, Vec<usize>)> = None;
            for from in 0..best.len() {
                for to in 0..best.len() {
                    let mut moved = best.clone();
                    let network = moved.remove(from);
                    moved.insert(to, network);
                    let spent = cost(&whole(&moved), demands);
                    if spent < improved.as_ref().map_or(least, |(cost, _)| *cost) {
                        improved = Some((spent, moved));
                    }
                }
            }
            let Some((spent, moved)) = improved else {
                break;
            };
            least = spent;
            best = moved;
        }
    }
    whole(&best)
}

/// `ranks` made the next permutation in lexicographic order; `false` after
/// the last.
fn next_permutation(ranks: &mut [usize]) -> bool {
    let Some(pivot) = (1..ranks.len()).rev().find(|at| ranks[at - 1] < ranks[*at]) else {
        return false;
    };
    let swap = (pivot..ranks.len())
        .rev()
        .find(|at| ranks[*at] > ranks[pivot - 1])
        .unwrap_or(pivot);
    ranks.swap(pivot - 1, swap);
    ranks[pivot..].reverse();
    true
}

#[cfg(test)]
mod tests {
    use super::{Demand, EXHAUSTIVE, cost, next_permutation, order};

    /// Verifies: REQ-DIAGRAM-35. Technique: partition. Oracle: specification.
    #[test]
    fn an_order_costs_the_buses_a_machine_s_lines_pass_and_a_bar_s_gaps() {
        // Lines from 0 down to 2 pass 1; to 3 pass 1 and 2.
        assert_eq!(cost(&[0, 1, 2, 3], &[Demand::Lines(vec![0, 2, 3])]), 3);
        // Its three buses together: the line to the third passes the second.
        assert_eq!(cost(&[0, 2, 3, 1], &[Demand::Lines(vec![0, 2, 3])]), 1);
        assert_eq!(cost(&[0, 2, 1], &[Demand::Lines(vec![2, 0])]), 0);
        // A bar joining 0 and 3 ends two buses short.
        assert_eq!(cost(&[0, 1, 2, 3], &[Demand::Bar(vec![3, 0])]), 2);
        // A bar of no bus of the site costs nothing.
        assert_eq!(cost(&[0, 1], &[Demand::Bar(vec![7])]), 0);
    }

    /// Verifies: REQ-DIAGRAM-35. Technique: partition. Oracle: specification.
    #[test]
    fn every_permutation_follows_the_one_before_until_the_last() {
        let mut ranks = vec![0, 1, 2];
        let mut seen = vec![ranks.clone()];
        while next_permutation(&mut ranks) {
            seen.push(ranks.clone());
        }
        assert_eq!(
            seen,
            [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0]
            ]
        );
        assert!(!next_permutation(&mut []));
    }

    /// Verifies: REQ-DIAGRAM-35. Technique: boundary, metamorphic. Oracle: invariant.
    #[test]
    fn the_cheapest_order_is_found_and_the_first_of_equals_kept() {
        // Exhaustive: the machine on 10 and 30 stands between them.
        assert_eq!(
            order(&[1], &[10, 20, 30], &[Demand::Lines(vec![10, 30])]),
            [1, 10, 30, 20]
        );
        // Nothing to gain: the starting order stays.
        assert_eq!(order(&[], &[10, 20], &[]), [10, 20]);
        // Beyond the bound, the local search: a machine on the first and the
        // last of nine networks costs seven, and one network moved brings
        // them together.
        let own: Vec<usize> = (0..=EXHAUSTIVE).collect();
        let demands = [Demand::Lines(vec![0, EXHAUSTIVE])];
        assert_eq!(cost(&own, &demands), EXHAUSTIVE - 1);
        let found = order(&[], &own, &demands);
        assert_eq!(cost(&found, &demands), 0);
        let mut sorted = found.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, own);
    }
}
