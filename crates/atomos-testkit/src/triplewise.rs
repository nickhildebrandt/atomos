// SPDX-License-Identifier: Apache-2.0

//! Triplewise combinations: rows that between them hold every triple of
//! levels of every three factors -- combinatorial testing's t-way coverage
//! at strength three, the depth CONTRIBUTING §7a rule 11 asks of a critical
//! requirement's interacting parameters. ISO/IEC/IEEE 29119-4 does not
//! define it (5.2.5 defines all combinations, pairs, each choice and base
//! choice); its source is the literature decision 0259 cites: Kuhn, Wallace
//! and Gallo (IEEE TSE 30(6), 2004) found 89 % to 99 % of the faults they
//! studied triggered by at most three parameters, 70 % to 97 % by at most
//! two.
//!
//! The form is [`pairwise`]'s: the number of levels of each factor in, rows
//! out, the pairs said apart in no row, and the same refusal, [`Unfitted`],
//! where the pairs apart leave a pair not apart in no valid row. The rows
//! are [`pairwise`]'s growth at strength three: the first three factors'
//! every triple, then each next factor added to the rows there are -- each
//! row the level that covers the most triples not covered yet -- and rows
//! added for the triples left. Deterministic: the same factors give the
//! same rows.
//!
//! A triple is covered where a valid row can hold it. One that holds a pair
//! apart cannot; nor can one whose pairs each lie in a valid row though no
//! valid row holds all three -- pairs apart that leave a fourth factor no
//! level beside the three -- which no pair apart could say, and which is
//! therefore no refusal: the pairs apart rule it out, and the rows leave it
//! out.
//!
//! Where there are fewer factors than three, a triple of them is a
//! combination of them all: the rows are each combination that holds no
//! pair apart, and none where there is no factor.

use crate::pairwise::{self, Pair, Row, Unfitted};

/// Rows holding every triple of levels of every three of `levels` -- the
/// number of levels of each factor, each at least one -- that a row holding
/// no pair `apart` keeps apart can hold, and no such pair.
///
/// # Errors
///
/// [`Unfitted`], as [`pairwise::rows`] refuses, exactly where a pair not
/// apart lies in no row that keeps every pair apart out, naming every such
/// pair.
pub fn rows(levels: &[usize], apart: &dyn Fn(Pair) -> bool) -> Result<Vec<Row>, Unfitted> {
    pairwise::grown::<3>(levels, apart)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::rows;
    use crate::pairwise::tests::{factors_and_apart, factors_of, held, implied, pair, valid};
    use crate::pairwise::{self, Pair, Unfitted};

    /// A triple: three factors, each with its level, in the order of the
    /// factors.
    type Triple = [(usize, usize); 3];

    /// The triples `row` holds, in their order.
    fn triples(row: &[usize]) -> Vec<Triple> {
        let count = row.len();
        let mut every = Vec::new();
        for first in 0..count {
            for second in first + 1..count {
                for third in second + 1..count {
                    every.push([first, second, third].map(|factor| (factor, row[factor])));
                }
            }
        }
        every
    }

    /// The oracle, the definition of three-wise coverage counted by
    /// enumeration: every triple a valid whole row of `levels` holds -- a
    /// combination holding no pair `apart` keeps apart ([`valid`]) -- that
    /// no row of `found` holds, in their order.
    fn uncovered(
        levels: &[usize],
        found: &[Vec<usize>],
        apart: &dyn Fn(Pair) -> bool,
    ) -> Vec<Triple> {
        let covered: BTreeSet<Triple> = found.iter().flat_map(|row| triples(row)).collect();
        let wanted: BTreeSet<Triple> = valid(levels, apart)
            .iter()
            .flat_map(|row| triples(row))
            .collect();
        wanted.difference(&covered).copied().collect()
    }

    /// Whether `row` holds a pair `apart` keeps apart.
    fn breaks(row: &[usize], apart: &dyn Fn(Pair) -> bool) -> bool {
        held(row).into_iter().any(apart)
    }

    /// Whether each row of `found` holds a level of each of `levels`'
    /// factors within its count.
    fn within(levels: &[usize], found: &[Vec<usize>]) -> bool {
        found.iter().all(|row| {
            row.len() == levels.len() && row.iter().zip(levels).all(|(level, count)| level < count)
        })
    }

    /// Every list of one to five factors of two to four levels each.
    fn small_sets() -> Vec<Vec<usize>> {
        let mut sets = Vec::new();
        let mut shorter: Vec<Vec<usize>> = vec![Vec::new()];
        for _ in 0..5 {
            shorter = shorter
                .iter()
                .flat_map(|set| {
                    (2..=4).map(move |count| {
                        let mut longer = set.clone();
                        longer.push(count);
                        longer
                    })
                })
                .collect();
            sets.extend(shorter.iter().cloned());
        }
        sets
    }

    /// Verifies: REQ-TEST-908. Technique: exhaustive. Oracle: specification.
    ///
    /// Every list of one to five factors of two to four levels, 363 of
    /// them: every triple of levels of every three factors in some row,
    /// counted by enumeration ([`uncovered`]); each row a level of each
    /// factor within its count; no more rows than every combination, and no
    /// fewer than the three largest factors' product -- every combination
    /// itself where there are three factors or fewer; and the same rows
    /// every time.
    #[test]
    fn every_triple_of_levels_is_in_a_row_for_every_small_set_of_factors() {
        let none = |_: Pair| false;
        let sets = small_sets();
        assert_eq!(sets.len(), 3 + 9 + 27 + 81 + 243);
        for levels in sets {
            let found = rows(&levels, &none).expect("nothing apart");
            assert_eq!(
                uncovered(&levels, &found, &none),
                Vec::<Triple>::new(),
                "{levels:?}"
            );
            assert!(within(&levels, &found), "{levels:?}: {found:?}");
            let every = valid(&levels, &none);
            let largest: usize = {
                let mut sorted = levels.clone();
                sorted.sort_unstable();
                sorted.iter().rev().take(3).product()
            };
            assert!(found.len() >= largest, "{levels:?}");
            assert!(found.len() <= every.len(), "{levels:?}");
            if levels.len() <= 3 {
                assert_eq!(found, every, "{levels:?}");
            }
            assert_eq!(Ok(found), rows(&levels, &none), "{levels:?}");
        }
    }

    /// Verifies: REQ-TEST-908. Technique: exhaustive. Oracle: specification.
    ///
    /// A breaker of the oracle the other tests judge by: rows with one row
    /// dropped are refused. The eight rows of even parity over four factors
    /// of two levels, written out, are an orthogonal array of strength three
    /// and index one, in which each triple stands in one row alone, four
    /// triples to a row: whichever row is dropped, the oracle names exactly
    /// its four triples.
    #[test]
    fn rows_with_any_one_dropped_leave_the_triples_it_alone_held_uncovered() {
        let none = |_: Pair| false;
        let levels = [2, 2, 2, 2];
        let even: Vec<Vec<usize>> = valid(&levels, &none)
            .into_iter()
            .filter(|row| row.iter().sum::<usize>() % 2 == 0)
            .collect();
        assert_eq!(even.len(), 8);
        assert_eq!(uncovered(&levels, &even, &none), Vec::<Triple>::new());
        for dropped in 0..even.len() {
            let mut fewer = even.clone();
            let row = fewer.remove(dropped);
            assert_eq!(uncovered(&levels, &fewer, &none), triples(&row), "{row:?}");
        }
    }

    /// Verifies: REQ-TEST-908. Technique: combinatorial. Oracle: specification.
    ///
    /// Worked out by hand. Three factors of two levels: every combination.
    /// Four: each of the first three factors' rows takes the fourth's level
    /// that covers the most triples not covered yet, the lower of two that
    /// cover as many -- the eight rows of even parity, an orthogonal array,
    /// no row added. Where the fourth factor has a third level, the rows
    /// take the same levels, and the triples of the third level left get
    /// rows: a row of their own, which a later triple shares where the row
    /// holds, of each of its factors, its level or none yet, and the factors
    /// a row was not given filled by their first level. Sixteen factors of
    /// two to five levels: about a hundred rows, not millions.
    #[test]
    fn each_row_takes_the_level_that_covers_most_and_the_triples_left_get_rows() {
        let none = |_: Pair| false;
        assert_eq!(rows(&[2, 2, 2], &none), Ok(valid(&[2, 2, 2], &none)));
        let even = vec![
            vec![0, 0, 0, 0],
            vec![0, 0, 1, 1],
            vec![0, 1, 0, 1],
            vec![0, 1, 1, 0],
            vec![1, 0, 0, 1],
            vec![1, 0, 1, 0],
            vec![1, 1, 0, 0],
            vec![1, 1, 1, 1],
        ];
        assert_eq!(rows(&[2, 2, 2, 2], &none), Ok(even.clone()));
        // Left are the twelve triples of 3=2, in their order. 0=0 1=0 3=2
        // gets a row, 0=0 1=1 3=2 another; 0=0 2=0 3=2 shares the first,
        // 0=0 2=1 3=2 the second; 0=1 with 1=0 and with 1=1 get a row each,
        // which 0=1 2=0 and 0=1 2=1 share. 1=0 2=1 3=2 and 1=1 2=0 3=2 fit
        // none of the four, and get rows of their own, their 0 filled.
        let mut grown = even;
        grown.extend([
            vec![0, 0, 0, 2],
            vec![0, 1, 1, 2],
            vec![1, 0, 0, 2],
            vec![1, 1, 1, 2],
            vec![0, 0, 1, 2],
            vec![0, 1, 0, 2],
        ]);
        assert_eq!(rows(&[2, 2, 2, 3], &none), Ok(grown));
        let sixteen = [4, 2, 3, 2, 2, 5, 2, 3, 2, 2, 4, 2, 2, 3, 2, 2];
        let many = rows(&sixteen, &none).expect("nothing apart");
        assert!(many.len() <= 120, "{} rows", many.len());
    }

    /// Verifies: REQ-TEST-908. Technique: boundary. Oracle: specification.
    ///
    /// Fewer factors than three: no factor, no rows; one or two, every
    /// combination of them that holds no pair apart; three of one level
    /// each, the one row.
    #[test]
    fn fewer_factors_than_three_take_every_combination_that_holds_no_pair_apart() {
        let none = |_: Pair| false;
        assert_eq!(rows(&[], &none), Ok(Vec::<Vec<usize>>::new()));
        assert_eq!(rows(&[3], &none), Ok(vec![vec![0], vec![1], vec![2]]));
        assert_eq!(rows(&[2, 3], &none), Ok(valid(&[2, 3], &none)));
        let first = |each: Pair| each == pair(0, 0, 1, 0);
        assert_eq!(
            rows(&[2, 2], &first),
            Ok(vec![vec![0, 1], vec![1, 0], vec![1, 1]])
        );
        let every = |_: Pair| true;
        assert_eq!(rows(&[2, 2], &every), Ok(Vec::<Vec<usize>>::new()));
        assert_eq!(rows(&[1, 1, 1], &none), Ok(vec![vec![0, 0, 0]]));
    }

    /// Verifies: REQ-TEST-908. Technique: partition. Oracle: specification.
    ///
    /// Worked out by hand. Two pairs apart that leave a third in no valid
    /// row -- 0=0 apart from 2=0, 1=0 from 2=1 -- are refused as pairwise
    /// refuses them, naming the pair they imply. Three that leave a triple
    /// in no valid row while each of its pairs has one -- the first, second
    /// and third factors' 0 each apart from another level of the fourth --
    /// are no refusal: every other triple a valid row holds is in a row,
    /// that one in none. Where every pair is apart, no triple is wanted,
    /// and no rows hold it.
    #[test]
    fn a_pair_the_pairs_apart_imply_is_said_and_a_triple_they_rule_out_left_out() {
        let two = |each: Pair| [pair(0, 0, 2, 0), pair(1, 0, 2, 1)].contains(&each);
        let refused = rows(&[2, 2, 2], &two).expect_err("no row holds 0=0 1=0");
        assert_eq!(
            refused,
            Unfitted {
                implied: vec![pair(0, 0, 1, 0)],
            }
        );
        assert_eq!(Err(refused.clone()), pairwise::rows(&[2, 2, 2], &two));
        assert_eq!(
            refused.to_string(),
            "the pairs apart leave no row for 0=0 1=0"
        );
        let levels = [2, 2, 2, 3];
        let three =
            |each: Pair| [pair(0, 0, 3, 0), pair(1, 0, 3, 1), pair(2, 0, 3, 2)].contains(&each);
        let found = rows(&levels, &three).expect("the pairs apart imply no pair");
        assert_eq!(uncovered(&levels, &found, &three), Vec::<Triple>::new());
        assert!(found.iter().all(|row| !breaks(row, &three)), "{found:?}");
        assert!(!found.iter().any(|row| row[..3] == [0, 0, 0]), "{found:?}");
        let every = |_: Pair| true;
        assert_eq!(rows(&[2, 3, 2], &every), Ok(Vec::<Vec<usize>>::new()));
    }

    proptest! {
        // Ten thousand cases, not the tier's, as pairwise's own property
        // runs: the sets on which a greedy level leaves a row no valid
        // whole row, and those whose pairs apart rule a triple out, are
        // rare among sets of these sizes, and the cases take seconds.
        #![proptest_config(crate::properties::with_cases(10_000))]
        /// Verifies: REQ-TEST-908. Technique: property. Oracle: specification.
        ///
        /// Over random sets of two to five factors of one to three levels
        /// and random pairs apart, against every combination enumerated:
        /// where each pair not apart is in a valid one ([`implied`] finds
        /// none), rows that hold every triple a valid combination holds and
        /// no pair apart, each level within its count, no more rows than
        /// every combination, the same each time -- every valid combination
        /// where there are fewer than three factors; where some pair is in
        /// none, exactly those pairs, named.
        #[test]
        fn rows_are_made_exactly_where_every_pair_fits_and_hold_every_triple_a_valid_row_can(
            (levels, apart) in factors_and_apart(),
        ) {
            let is_apart = |each: Pair| apart.contains(&each);
            let left = implied(&levels, &is_apart);
            match rows(&levels, &is_apart) {
                Ok(found) => {
                    prop_assert_eq!(left, Vec::new());
                    prop_assert_eq!(uncovered(&levels, &found, &is_apart), Vec::<Triple>::new());
                    prop_assert!(found.iter().all(|row| !breaks(row, &is_apart)), "{found:?}");
                    prop_assert!(within(&levels, &found));
                    prop_assert!(found.len() <= levels.iter().product::<usize>());
                    if levels.len() < 3 {
                        prop_assert_eq!(&found, &valid(&levels, &is_apart));
                    }
                    prop_assert_eq!(Ok(found), rows(&levels, &is_apart));
                }
                Err(Unfitted { implied }) => prop_assert_eq!(implied, left),
            }
        }
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-TEST-908. Technique: property. Oracle: invariant.
        ///
        /// Over random lists of zero to ten factors of one to six levels and
        /// a few random pairs apart, too large to enumerate: rows whose every
        /// level is within its factor's count, that hold no pair apart and
        /// are no more than every combination, the same each time; or a
        /// refusal whose every pair named is one not apart.
        #[test]
        fn rows_of_any_list_of_factors_keep_their_levels_in_range_and_no_more_than_every_combination(
            (levels, apart) in factors_of(0..=10, 1..=6, vec![0.0, 0.005, 0.02]),
        ) {
            let is_apart = |each: Pair| apart.contains(&each);
            match rows(&levels, &is_apart) {
                Ok(found) => {
                    prop_assert!(within(&levels, &found), "{levels:?}");
                    prop_assert!(found.iter().all(|row| !breaks(row, &is_apart)), "{levels:?}");
                    prop_assert!(found.len() <= levels.iter().product::<usize>(), "{levels:?}");
                    prop_assert_eq!(Ok(found), rows(&levels, &is_apart));
                }
                Err(Unfitted { implied }) => {
                    prop_assert!(!implied.is_empty());
                    prop_assert!(implied.iter().all(|each| !is_apart(*each)), "{implied:?}");
                }
            }
        }
    }
}
