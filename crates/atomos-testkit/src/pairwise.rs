// SPDX-License-Identifier: Apache-2.0

//! Pairwise combinations: rows that between them hold every pair of levels
//! of every two factors, in far fewer rows than every combination there is.
//! In-parameter-order growth (IPO): the first two factors' every pair, then
//! each next factor added to the rows there are -- each row the level that
//! covers the most pairs not covered yet -- and rows added for the pairs left.
//! A pair said to be apart is in no row, and no pair is left out for it but
//! the pairs it is. Deterministic: the same factors give the same rows, which
//! a test that names a row by its number needs.

use std::collections::BTreeSet;

/// One row: a level of each factor, by its index.
pub type Row = Vec<usize>;

/// Factor `a` at level `x` beside factor `b` at level `y`, `a` before `b`.
pub type Pair = (usize, usize, usize, usize);

/// Where a row has no level of a factor yet: filled, at the end, with the
/// first that fits.
const UNSET: usize = usize::MAX;

/// Rows holding every pair of levels of every two of `levels` -- the number
/// of levels of each factor, each at least one -- but the pairs `apart`
/// keeps apart, which are in none.
///
/// # Panics
///
/// Where no level of a factor fits a row beside the levels it holds: two
/// pairs apart that leave a third no row can hold, which `apart` has to say
/// too.
#[must_use]
pub fn rows(levels: &[usize], apart: &dyn Fn(Pair) -> bool) -> Vec<Row> {
    match levels {
        [] => return Vec::new(),
        [only] => return (0..*only).map(|level| vec![level]).collect(),
        _ => {}
    }
    let fits = |row: &Row, factor: usize, level: usize| {
        row.iter().enumerate().all(|(other, &held)| {
            other == factor
                || held == UNSET
                || !apart(if other < factor {
                    (other, held, factor, level)
                } else {
                    (factor, level, other, held)
                })
        })
    };
    let mut rows: Vec<Row> = Vec::new();
    for x in 0..levels[0] {
        for y in 0..levels[1] {
            if !apart((0, x, 1, y)) {
                rows.push(vec![x, y]);
            }
        }
    }
    for (factor, &count) in levels.iter().enumerate().skip(2) {
        let mut wanted: BTreeSet<Pair> = BTreeSet::new();
        for (earlier, &earlier_count) in levels.iter().enumerate().take(factor) {
            for x in 0..earlier_count {
                for y in 0..count {
                    if !apart((earlier, x, factor, y)) {
                        wanted.insert((earlier, x, factor, y));
                    }
                }
            }
        }
        across(&mut rows, factor, count, &mut wanted, &fits);
        down(&mut rows, factor, &mut wanted, &fits);
    }
    for row in &mut rows {
        for factor in 0..row.len() {
            if row[factor] == UNSET {
                let level = (0..levels[factor])
                    .find(|level| fits(row, factor, *level))
                    .unwrap_or_else(|| panic!("no level of factor {factor} fits {row:?}"));
                row[factor] = level;
            }
        }
    }
    rows
}

/// Each row given the level of `factor` that fits it and covers the most
/// pairs `wanted`.
fn across(
    rows: &mut [Row],
    factor: usize,
    count: usize,
    wanted: &mut BTreeSet<Pair>,
    fits: &dyn Fn(&Row, usize, usize) -> bool,
) {
    for row in rows {
        let covered = |level: usize, wanted: &BTreeSet<Pair>| {
            (0..factor)
                .filter(|earlier| {
                    row[*earlier] != UNSET
                        && wanted.contains(&(*earlier, row[*earlier], factor, level))
                })
                .count()
        };
        let best = (0..count)
            .filter(|level| fits(row, factor, *level))
            .max_by_key(|level| (covered(*level, wanted), usize::MAX - level))
            .unwrap_or_else(|| panic!("no level of factor {factor} fits {row:?}"));
        for (earlier, &held) in row.iter().enumerate() {
            if held != UNSET {
                wanted.remove(&(earlier, held, factor, best));
            }
        }
        row.push(best);
    }
}

/// A row for each pair still `wanted`, sharing one where it fits.
fn down(
    rows: &mut Vec<Row>,
    factor: usize,
    wanted: &mut BTreeSet<Pair>,
    fits: &dyn Fn(&Row, usize, usize) -> bool,
) {
    while let Some(&(earlier, x, _, y)) = wanted.iter().next() {
        let shared = rows.iter().position(|row| {
            row[factor] == y
                && (row[earlier] == x || (row[earlier] == UNSET && fits(row, earlier, x)))
        });
        let index = shared.unwrap_or_else(|| {
            let mut row = vec![UNSET; factor + 1];
            row[factor] = y;
            rows.push(row);
            rows.len() - 1
        });
        rows[index][earlier] = x;
        for (other, &held) in rows[index].iter().enumerate().take(factor) {
            if held != UNSET {
                wanted.remove(&(other, held, factor, y));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Pair, rows};

    /// Every pair of levels of every two factors but those apart, in some
    /// row, and those in none.
    fn as_it_should(levels: &[usize], rows: &[Vec<usize>], apart: &dyn Fn(Pair) -> bool) -> bool {
        (0..levels.len()).all(|a| {
            (a + 1..levels.len()).all(|b| {
                (0..levels[a]).all(|x| {
                    (0..levels[b]).all(|y| {
                        rows.iter().any(|row| row[a] == x && row[b] == y) != apart((a, x, b, y))
                    })
                })
            })
        })
    }

    #[test]
    fn every_pair_of_levels_is_in_a_row_and_far_fewer_rows_than_combinations() {
        let none = |_: Pair| false;
        for levels in [
            vec![2, 2],
            vec![2, 2, 2],
            vec![3, 3, 3, 3],
            vec![4, 2, 3, 2, 2, 5, 2, 3, 2, 2, 4, 2, 2, 3, 2, 2],
            vec![1, 3, 1, 2],
        ] {
            let found = rows(&levels, &none);
            assert!(as_it_should(&levels, &found, &none), "{levels:?}");
            assert!(
                found.iter().all(|row| row.len() == levels.len()
                    && row.iter().zip(&levels).all(|(level, count)| level < count)),
                "{levels:?}: {found:?}"
            );
            let combinations: usize = levels.iter().product();
            let largest_pair = {
                let mut sorted = levels.clone();
                sorted.sort_unstable();
                sorted.iter().rev().take(2).product::<usize>()
            };
            assert!(found.len() >= largest_pair, "{levels:?}");
            assert!(
                found.len() <= combinations,
                "{levels:?}: {} rows",
                found.len()
            );
        }
        // Sixteen factors of two to five levels: a few dozen rows, not
        // millions.
        let many = rows(&[4, 2, 3, 2, 2, 5, 2, 3, 2, 2, 4, 2, 2, 3, 2, 2], &none);
        assert!(many.len() <= 40, "{} rows", many.len());
        // And the same rows every time.
        assert_eq!(
            many,
            rows(&[4, 2, 3, 2, 2, 5, 2, 3, 2, 2, 4, 2, 2, 3, 2, 2], &none)
        );
        assert_eq!(rows(&[], &none), Vec::<Vec<usize>>::new());
        assert_eq!(rows(&[3], &none), vec![vec![0], vec![1], vec![2]]);
    }

    #[test]
    fn a_pair_kept_apart_is_in_no_row_and_every_other_pair_still_is() {
        let levels = [3, 3, 3, 3, 2];
        // The first two factors' first levels, the second's last beside the
        // fourth's, and the last factor's second level beside the first's
        // third: apart at the start, in the middle and at the end.
        let apart = |pair: Pair| matches!(pair, (0, 0, 1, 0) | (1, 2, 3, 0) | (0, 2, 4, 1));
        let found = rows(&levels, &apart);
        assert!(as_it_should(&levels, &found, &apart), "{found:?}");
    }

    #[test]
    #[should_panic(expected = "no level of factor 1 fits")]
    fn two_pairs_apart_that_leave_a_level_no_row_say_so() {
        // The first factor's second level is apart from both of the second
        // factor's: a pair beside the third factor's no row can hold.
        let apart = |pair: Pair| matches!(pair, (0, 1, 1, _));
        let _ = rows(&[2, 2, 2], &apart);
    }
}
