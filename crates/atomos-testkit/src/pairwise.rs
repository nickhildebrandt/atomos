// SPDX-License-Identifier: Apache-2.0

//! Pairwise combinations: rows that between them hold every pair of levels
//! of every two factors, in far fewer rows than every combination there is.
//! In-parameter-order growth (IPO): the first two factors' every pair, then
//! each next factor added to the rows there are -- each row the level that
//! covers the most pairs not covered yet -- and rows added for the pairs left.
//! A pair said to be apart is in no row, and no pair is left out for it but
//! the pairs it is. Deterministic: the same factors give the same rows, which
//! a test that names a row by its number needs.
//!
//! Where the pairs apart leave a row a factor no level of which fits beside
//! what the row holds, no rows are made, and the error names the factor and
//! the levels it could not stand beside ([`Unfitted`]), for the caller to
//! say in its own names. Most often two pairs apart imply a third the caller
//! did not say; as the growth never goes back on a level it chose, it may
//! also be levels a row could hold had it chosen otherwise.

use std::collections::BTreeSet;
use std::fmt;

/// One row: a level of each factor, by its index.
pub type Row = Vec<usize>;

/// A factor at one of its levels, each by its index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Level {
    /// The factor, by its index among the factors.
    pub factor: usize,
    /// The level, by its index among the factor's levels.
    pub level: usize,
}

impl fmt::Display for Level {
    /// `factor=level`, by their indices.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.factor, self.level)
    }
}

/// Two levels of two factors, the one of the earlier factor first: one pair
/// has one form, whichever order its levels were named in ([`Pair::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pair {
    earlier: Level,
    later: Level,
}

impl Pair {
    /// `one` beside `other`, in either order. `None` where both are levels
    /// of one factor, which no row holds beside each other.
    #[must_use]
    pub fn of(one: Level, other: Level) -> Option<Self> {
        match one.factor.cmp(&other.factor) {
            std::cmp::Ordering::Less => Some(Self {
                earlier: one,
                later: other,
            }),
            std::cmp::Ordering::Greater => Some(Self {
                earlier: other,
                later: one,
            }),
            std::cmp::Ordering::Equal => None,
        }
    }

    /// The level of the earlier factor.
    #[must_use]
    pub fn earlier(&self) -> Level {
        self.earlier
    }

    /// The level of the later factor.
    #[must_use]
    pub fn later(&self) -> Level {
        self.later
    }
}

/// No level of a factor fits a row beside the levels it holds. Most often
/// the pairs apart imply one more that they do not say, which the caller's
/// table of pairs apart then names too; the growth never goes back on a
/// level it chose, so it may also be levels another choice would have
/// kept out of one row.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no level of factor {factor} fits beside {}", said(.beside))]
pub struct Unfitted {
    /// The factor no level of which fits.
    pub factor: usize,
    /// The levels the row held, in their factors' order.
    pub beside: Vec<Level>,
}

/// Levels as `factor=level`, a space between.
fn said(levels: &[Level]) -> String {
    levels
        .iter()
        .map(Level::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A row as it grows: each factor's level, or none yet.
type Growing = Vec<Option<usize>>;

/// Whether a row so far may take a factor's level: the row, the factor and
/// the level.
type Fits<'a> = dyn Fn(&[Option<usize>], usize, usize) -> bool + 'a;

/// Rows holding every pair of levels of every two of `levels` -- the number
/// of levels of each factor, each at least one -- but the pairs `apart`
/// keeps apart, which are in none.
///
/// # Errors
///
/// [`Unfitted`] where no level of a factor fits a row beside the levels it
/// holds: two pairs apart that leave a third no row can hold, which
/// `apart` has to say too.
pub fn rows(levels: &[usize], apart: &dyn Fn(Pair) -> bool) -> Result<Vec<Row>, Unfitted> {
    let fits = |row: &[Option<usize>], factor: usize, level: usize| {
        row.iter().enumerate().all(|(other, held)| {
            held.is_none_or(|held| {
                Pair::of(
                    Level {
                        factor: other,
                        level: held,
                    },
                    Level { factor, level },
                )
                .is_none_or(|pair| !apart(pair))
            })
        })
    };
    let mut rows: Vec<Growing> = Vec::new();
    match levels {
        [] => return Ok(Vec::new()),
        [only] => return Ok((0..*only).map(|level| vec![level]).collect()),
        [first, second, ..] => {
            for x in 0..*first {
                for y in 0..*second {
                    if fits(&[Some(x)], 1, y) {
                        rows.push(vec![Some(x), Some(y)]);
                    }
                }
            }
        }
    }
    for (factor, &count) in levels.iter().enumerate().skip(2) {
        let mut wanted: BTreeSet<Pair> = BTreeSet::new();
        for (earlier, &earlier_count) in levels.iter().enumerate().take(factor) {
            for x in 0..earlier_count {
                for y in 0..count {
                    let pair = Pair {
                        earlier: Level {
                            factor: earlier,
                            level: x,
                        },
                        later: Level { factor, level: y },
                    };
                    if !apart(pair) {
                        wanted.insert(pair);
                    }
                }
            }
        }
        across(&mut rows, factor, count, &mut wanted, &fits)?;
        down(&mut rows, factor, &mut wanted, &fits);
    }
    rows.into_iter()
        .map(|mut row| {
            for factor in 0..row.len() {
                if row[factor].is_none() {
                    row[factor] = Some(
                        (0..levels[factor])
                            .find(|level| fits(&row, factor, *level))
                            .ok_or_else(|| unfitted(&row, factor))?,
                    );
                }
            }
            Ok(row.into_iter().flatten().collect())
        })
        .collect()
}

/// Why no level of `factor` fits `row`: the levels it holds.
fn unfitted(row: &[Option<usize>], factor: usize) -> Unfitted {
    Unfitted {
        factor,
        beside: row
            .iter()
            .enumerate()
            .filter_map(|(factor, held)| held.map(|level| Level { factor, level }))
            .collect(),
    }
}

/// Each row given the level of `factor` that fits it and covers the most
/// pairs `wanted`.
fn across(
    rows: &mut [Growing],
    factor: usize,
    count: usize,
    wanted: &mut BTreeSet<Pair>,
    fits: &Fits<'_>,
) -> Result<(), Unfitted> {
    for row in rows {
        let pairs = |row: &Growing, level: usize| -> Vec<Pair> {
            row.iter()
                .enumerate()
                .filter_map(|(earlier, held)| {
                    held.map(|held| Pair {
                        earlier: Level {
                            factor: earlier,
                            level: held,
                        },
                        later: Level { factor, level },
                    })
                })
                .collect()
        };
        let best = (0..count)
            .filter(|level| fits(row, factor, *level))
            .max_by_key(|level| {
                let covered = pairs(row, *level)
                    .iter()
                    .filter(|pair| wanted.contains(pair))
                    .count();
                (covered, usize::MAX - level)
            })
            .ok_or_else(|| unfitted(row, factor))?;
        for pair in pairs(row, best) {
            wanted.remove(&pair);
        }
        row.push(Some(best));
    }
    Ok(())
}

/// A row for each pair still `wanted`, sharing one where it fits.
fn down(rows: &mut Vec<Growing>, factor: usize, wanted: &mut BTreeSet<Pair>, fits: &Fits<'_>) {
    while let Some(pair) = wanted.pop_first() {
        let (
            Level {
                factor: earlier,
                level: x,
            },
            Level { level: y, .. },
        ) = (pair.earlier, pair.later);
        let shared = rows.iter().position(|row| {
            row[factor] == Some(y)
                && (row[earlier] == Some(x) || (row[earlier].is_none() && fits(row, earlier, x)))
        });
        let index = shared.unwrap_or_else(|| {
            let mut row = vec![None; factor + 1];
            row[factor] = Some(y);
            rows.push(row);
            rows.len() - 1
        });
        rows[index][earlier] = Some(x);
        for (other, held) in rows[index].iter().enumerate().take(factor) {
            if let Some(held) = *held {
                wanted.remove(&Pair {
                    earlier: Level {
                        factor: other,
                        level: held,
                    },
                    later: Level { factor, level: y },
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::{btree_set, vec};
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, proptest};

    use super::{Level, Pair, Unfitted, rows};

    /// The pair of factor `a` at level `x` and factor `b` at `y`.
    fn pair(a: usize, x: usize, b: usize, y: usize) -> Pair {
        Pair::of(
            Level {
                factor: a,
                level: x,
            },
            Level {
                factor: b,
                level: y,
            },
        )
        .expect("two factors")
    }

    /// Every pair of levels of every two factors but those apart, in some
    /// row, and those in none.
    fn as_it_should(levels: &[usize], rows: &[Vec<usize>], apart: &dyn Fn(Pair) -> bool) -> bool {
        (0..levels.len()).all(|a| {
            (a + 1..levels.len()).all(|b| {
                (0..levels[a]).all(|x| {
                    (0..levels[b]).all(|y| {
                        rows.iter().any(|row| row[a] == x && row[b] == y) != apart(pair(a, x, b, y))
                    })
                })
            })
        })
    }

    /// Requirement: the variants hold every interaction of two blocks in
    /// far fewer machines than every combination (round 14, analysis A1).
    /// Technique: combinatorial, over factor counts of one to sixteen and
    /// one to five levels. Oracle: the definition of a pairwise covering
    /// ([`as_it_should`]), each row's levels within their factor's count,
    /// and a row count between the two largest factors' product and every
    /// combination's.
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
            let found = rows(&levels, &none).expect("nothing apart");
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
        let sixteen = [4, 2, 3, 2, 2, 5, 2, 3, 2, 2, 4, 2, 2, 3, 2, 2];
        let many = rows(&sixteen, &none).expect("nothing apart");
        assert!(many.len() <= 40, "{} rows", many.len());
        // And the same rows every time.
        assert_eq!(Ok(many), rows(&sixteen, &none));
        assert_eq!(rows(&[], &none), Ok(Vec::<Vec<usize>>::new()));
        assert_eq!(rows(&[3], &none), Ok(vec![vec![0], vec![1], vec![2]]));
    }

    /// Requirement: two levels the schema refuses together are in no
    /// variant, and every other pair still is. Technique: partition -- a
    /// pair apart among the first two factors, in the middle and at the
    /// end. Oracle: the covering's definition.
    #[test]
    fn a_pair_kept_apart_is_in_no_row_and_every_other_pair_still_is() {
        let levels = [3, 3, 3, 3, 2];
        let apart =
            |each: Pair| [pair(0, 0, 1, 0), pair(1, 2, 3, 0), pair(0, 2, 4, 1)].contains(&each);
        let found = rows(&levels, &apart).expect("the pairs apart imply no other");
        assert!(as_it_should(&levels, &found, &apart), "{found:?}");
    }

    /// Requirement: a pair has one form, whichever order its levels are
    /// named in, and two levels of one factor are no pair. Technique:
    /// partition of the factors' order. Oracle: the pair's definition.
    #[test]
    fn a_pair_is_the_same_in_either_order_and_one_factor_is_no_pair() {
        let one = Level {
            factor: 3,
            level: 1,
        };
        let other = Level {
            factor: 1,
            level: 4,
        };
        let pair = Pair::of(one, other).expect("two factors");
        assert_eq!(Pair::of(other, one), Some(pair));
        assert_eq!((pair.earlier(), pair.later()), (other, one));
        assert_eq!(
            Pair::of(
                one,
                Level {
                    factor: 3,
                    level: 0
                }
            ),
            None
        );
    }

    /// Requirement: pairs apart that leave a factor no level beside a row's
    /// are said, by the factor and what the row held, never answered with
    /// rows that break them. Technique: partition by where growth meets
    /// it -- a row as it is filled at the end, a row being widened, and the
    /// first two factors' rows. Oracle: the error's definition, worked out
    /// by hand for each.
    #[test]
    fn pairs_apart_that_leave_a_factor_no_level_are_said() {
        // The first factor's second level is apart from both of the
        // second's: the row made for it and the third factor has no level of
        // the second, found as the rows are filled at the end.
        let both = |each: Pair| {
            each.earlier()
                == Level {
                    factor: 0,
                    level: 1,
                }
                && each.later().factor == 1
        };
        let filled = rows(&[2, 2, 2], &both).expect_err("no row holds 0=1");
        assert_eq!(
            filled,
            Unfitted {
                factor: 1,
                beside: vec![
                    Level {
                        factor: 0,
                        level: 1
                    },
                    Level {
                        factor: 2,
                        level: 0
                    }
                ],
            }
        );
        assert_eq!(
            filled.to_string(),
            "no level of factor 1 fits beside 0=1 2=0"
        );
        // The first factor's one level apart from every level of the
        // third: no row the first two make can be widened by it.
        let third = |each: Pair| each.later().factor == 2 && each.earlier().factor == 0;
        assert_eq!(
            rows(&[1, 1, 2], &third),
            Err(Unfitted {
                factor: 2,
                beside: vec![
                    Level {
                        factor: 0,
                        level: 0
                    },
                    Level {
                        factor: 1,
                        level: 0
                    }
                ],
            })
        );
        // Of two factors alone, a pair apart is simply in no row.
        let first = |each: Pair| each == pair(0, 0, 1, 0);
        assert_eq!(rows(&[1, 2], &first), Ok(vec![vec![0, 1]]));
    }

    /// Factor counts of two to five factors of one to four levels, and a
    /// set of pairs apart among them.
    fn factors_and_apart() -> impl Strategy<Value = (Vec<usize>, Vec<Pair>)> {
        vec(1_usize..=4, 2..=5).prop_flat_map(|levels| {
            let pairs: Vec<Pair> = (0..levels.len())
                .flat_map(|a| (a + 1..levels.len()).map(move |b| (a, b)))
                .flat_map(|(a, b)| {
                    let levels = levels.clone();
                    (0..levels[a]).flat_map(move |x| (0..levels[b]).map(move |y| pair(a, x, b, y)))
                })
                .collect();
            let count = pairs.len();
            (
                Just(levels),
                btree_set(0..count, 0..=count.min(4))
                    .prop_map(move |chosen| chosen.into_iter().map(|i| pairs[i]).collect()),
            )
        })
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Requirement: the rows are a pairwise covering that keeps every
        /// pair apart out, or no rows and a true account of why. Technique:
        /// property over random factor counts and random sets of pairs
        /// apart. Oracle: [`as_it_should`] for rows; for an [`Unfitted`],
        /// that every level of its factor is apart from a level it names,
        /// and that the levels it names are themselves no pair apart.
        #[test]
        fn rows_cover_every_pair_not_apart_or_say_truly_why_not(
            (levels, apart) in factors_and_apart(),
        ) {
            let is_apart = |each: Pair| apart.contains(&each);
            match rows(&levels, &is_apart) {
                Ok(found) => {
                    prop_assert!(as_it_should(&levels, &found, &is_apart), "{found:?}");
                    prop_assert!(found.iter().all(|row| row.len() == levels.len()
                        && row.iter().zip(&levels).all(|(level, count)| level < count)));
                    // Deterministic.
                    prop_assert_eq!(Ok(found), rows(&levels, &is_apart));
                }
                Err(Unfitted { factor, beside }) => {
                    prop_assert!(beside.iter().all(|held| held.factor != factor));
                    for level in 0..levels[factor] {
                        prop_assert!(beside.iter().any(|held| {
                            Pair::of(*held, Level { factor, level }).is_some_and(is_apart)
                        }), "{factor}={level} fits beside {beside:?}");
                    }
                    for (index, one) in beside.iter().enumerate() {
                        for other in &beside[index + 1..] {
                            prop_assert!(!Pair::of(*one, *other).is_some_and(is_apart));
                        }
                    }
                }
            }
        }
    }
}
