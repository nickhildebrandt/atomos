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
//! The growth is of any strength -- the number of factors an interaction
//! holds a level of: two here, three in [`triplewise`](crate::triplewise)
//! -- as IPOG grows a t-way covering (Lei, Kacker, Kuhn, Okun and Lawrence,
//! "IPOG: A General Strategy for T-Way Software Testing", ECBS 2007): the
//! first factors' every interaction, and each step above taken over the
//! interactions a row would hold with the factor added. An interaction
//! left after a factor is added shares a row that holds, of each of its
//! factors, its level or none yet. At strength two that is the growth just
//! said, row for row.
//!
//! Pairs apart are constraints, and a row is valid where it holds none of
//! them. A row is kept as it grows only while it extends to a valid whole
//! row, as IPOG-C keeps a partial test (Yu, Nourozborazjany, Lei, Kacker
//! and Kuhn, "An efficient algorithm for constraint handling in
//! combinatorial test generation", ICST 2013): each row carries the first
//! valid whole row that holds what it holds, found by a depth-first search
//! over the factors it does not hold yet -- with forward checking, and in
//! each part of the factors that no pair apart joins on its own -- and is
//! grown only by a level that leaves it one. The growth therefore never
//! meets a level it cannot place, and each row ends as the whole row it
//! carries.
//!
//! Before any row is grown, every pair not apart is looked for in a valid
//! whole row. Where the pairs apart leave one in none -- most often two
//! pairs apart that imply a third the caller did not say -- no rows hold
//! every pair not apart, and none are made: the error names every such
//! pair ([`Unfitted`]), for the caller to say in its own names. That is
//! the one case of the error: where it is not, the rows are made.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::BTreeMap;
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

impl fmt::Display for Pair {
    /// The earlier level and the later, a space between.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.earlier, self.later)
    }
}

/// Pairs not apart that no valid row holds: each pair apart is kept out of
/// every row, and these then fit in none, so no rows hold every pair not
/// apart. The pairs apart imply them (implicit constraints); said apart
/// too, they leave the valid rows as they are and imply no other, so that
/// the pairs apart then have rows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the pairs apart leave no row for {}", said(.implied))]
pub struct Unfitted {
    /// Every such pair, in their order.
    pub implied: Vec<Pair>,
}

/// Pairs as their levels, a comma between.
fn said(pairs: &[Pair]) -> String {
    pairs
        .iter()
        .map(Pair::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The factors and the pairs apart: the input parameter model the rows are
/// drawn from (ISO/IEC/IEEE 29119-4, 5.2.5).
struct Model<'a> {
    /// The number of levels of each factor.
    levels: &'a [usize],
    /// For each factor and each of its levels, the levels apart from it:
    /// each pair asked of the caller once, as the search asks again and
    /// again, and most levels apart from none.
    apart_from: Vec<Vec<Vec<Level>>>,
    /// The factors in parts no pair apart joins, each part's factors in
    /// their order. The valid whole rows are every part's valid rows side
    /// by side, and the first is every part's first: each part is searched
    /// alone, so that a dead end in one is never searched again for every
    /// level of the factors of another.
    parts: Vec<Vec<usize>>,
    /// How many times the search has placed a factor's level, which a
    /// test counts.
    placed: Cell<usize>,
    /// The most placings the search makes before it gives up, answering
    /// that no row lies there: a test's bound, `usize::MAX` otherwise.
    limit: usize,
}

/// A row as it grows: the levels chosen so far, each factor's or none yet,
/// and the first valid whole row that holds them ([`Model::first`]).
struct Growing {
    held: Vec<Option<usize>>,
    whole: Row,
}

impl<'a> Model<'a> {
    /// The model of `levels`, with the pairs `apart` says are apart.
    fn new(levels: &'a [usize], apart: &dyn Fn(Pair) -> bool) -> Self {
        let mut from: Vec<Vec<Vec<Level>>> = levels
            .iter()
            .map(|count| vec![Vec::new(); *count])
            .collect();
        // Each factor's part, named by a factor in it.
        let mut part: Vec<usize> = (0..levels.len()).collect();
        let pairs = chosen::<2>(&every_level(levels), &[]);
        for [one, other] in pairs
            .into_iter()
            .filter(|&[earlier, later]| apart(Pair { earlier, later }))
        {
            from[one.factor][one.level].push(other);
            from[other.factor][other.level].push(one);
            let (kept, joined) = (part[one.factor], part[other.factor]);
            for name in &mut part {
                if *name == joined {
                    *name = kept;
                }
            }
        }
        let mut parts: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (factor, name) in part.into_iter().enumerate() {
            parts.entry(name).or_default().push(factor);
        }
        Self {
            levels,
            apart_from: from,
            parts: parts.into_values().collect(),
            placed: Cell::new(0),
            limit: usize::MAX,
        }
    }

    /// Whether `one` and `other` are apart.
    fn apart(&self, one: Level, other: Level) -> bool {
        self.apart_from[one.factor][one.level].contains(&other)
    }

    /// Whether `factor` at `level` is apart from no level `row` holds.
    fn fits(&self, row: &[Option<usize>], factor: usize, level: usize) -> bool {
        self.apart_from[factor][level]
            .iter()
            .all(|other| row[other.factor] != Some(other.level))
    }

    /// The first valid whole row, in the order of the factors and of their
    /// levels, that holds every level `held` holds -- levels none of which
    /// are apart from each other -- or `None` where there is none. Each
    /// held level is first checked forward ([`Model::open`]), so that one
    /// which leaves a factor no level is found before the search, never
    /// at its leaves after every level of the factors between.
    fn first(&self, held: &[Option<usize>]) -> Option<Row> {
        let mut row = held.to_vec();
        let open = held
            .iter()
            .enumerate()
            .all(|(factor, level)| level.is_none_or(|level| self.open(held, factor, level)));
        (open && self.parts.iter().all(|part| self.fill(&mut row, part)))
            .then(|| row.into_iter().flatten().collect())
    }

    /// Whether the factors of `part` that `row` holds no level of yet can
    /// each be given one, apart from none the row holds: given, by a
    /// depth-first search in the order of the factors and of their levels,
    /// the first such levels, else left as they were.
    fn fill(&self, row: &mut [Option<usize>], part: &[usize]) -> bool {
        let Some(factor) = part.iter().copied().find(|factor| row[*factor].is_none()) else {
            return true;
        };
        self.placed.set(self.placed.get() + 1);
        if self.placed.get() > self.limit {
            return false;
        }
        for level in 0..self.levels[factor] {
            row[factor] = Some(level);
            if self.admits(row, factor, level) && self.fill(row, part) {
                return true;
            }
        }
        row[factor] = None;
        false
    }

    /// Whether `row`, which holds `factor` at `level`, may: the level is
    /// apart from no other level the row holds, and leaves the search
    /// open ([`Model::open`]).
    fn admits(&self, row: &[Option<usize>], factor: usize, level: usize) -> bool {
        self.fits(row, factor, level) && self.open(row, factor, level)
    }

    /// Whether every factor `row` holds no level of yet that has a level
    /// apart from `factor` at `level`, which the row holds, still has a
    /// level that fits (forward checking): else no whole row lies below,
    /// and the search is cut there. The cut changes only how long the
    /// search takes, never the row it finds.
    fn open(&self, row: &[Option<usize>], factor: usize, level: usize) -> bool {
        self.apart_from[factor][level]
            .iter()
            .filter(|other| row[other.factor].is_none())
            .all(|other| {
                (0..self.levels[other.factor])
                    .any(|candidate| self.fits(row, other.factor, candidate))
            })
    }

    /// `held` with each of `levels`, where that leaves a valid whole row to
    /// grow towards.
    fn with(&self, held: &[Option<usize>], levels: &[Level]) -> Option<Growing> {
        let mut held = held.to_vec();
        for each in levels {
            if !self.fits(&held, each.factor, each.level) {
                return None;
            }
            held[each.factor] = Some(each.level);
        }
        self.first(&held).map(|whole| Growing { held, whole })
    }

    /// Every valid whole row, in the order of the factors and of their
    /// levels; none where there is no factor.
    fn every(&self) -> Vec<Row> {
        let mut rows: Vec<Vec<Option<usize>>> = Vec::new();
        if !self.levels.is_empty() {
            rows.push(vec![None; self.levels.len()]);
        }
        for (factor, &count) in self.levels.iter().enumerate() {
            let mut longer = Vec::new();
            for row in &rows {
                for level in (0..count).filter(|level| self.fits(row, factor, *level)) {
                    let mut grown = row.clone();
                    grown[factor] = Some(level);
                    longer.push(grown);
                }
            }
            rows = longer;
        }
        rows.into_iter()
            .map(|row| row.into_iter().flatten().collect())
            .collect()
    }
}

/// Rows holding every pair of levels of every two of `levels` -- the number
/// of levels of each factor, each at least one -- but the pairs `apart`
/// keeps apart, which are in none.
///
/// # Errors
///
/// [`Unfitted`] exactly where no such rows are: where a pair not apart lies
/// in no row that keeps every pair apart out, naming every such pair.
pub fn rows(levels: &[usize], apart: &dyn Fn(Pair) -> bool) -> Result<Vec<Row>, Unfitted> {
    grown::<2>(levels, apart)
}

/// Rows holding every interaction of `STRENGTH` of `levels`' factors that a
/// valid whole row holds: the growth of [`rows`], at two, and of
/// [`crate::triplewise::rows`], at three. An interaction no valid whole row
/// holds is no item to cover: one holding a pair apart, and, from three
/// factors on, one whose pairs each lie in a valid whole row though no such
/// row holds them all, which no pair apart can say. Where there are fewer
/// factors than the strength, an interaction of them is a combination of
/// them all, and the rows are every valid whole row.
///
/// # Errors
///
/// [`Unfitted`] exactly where a pair not apart lies in no valid whole row,
/// naming every such pair, whatever the strength.
pub(crate) fn grown<const STRENGTH: usize>(
    levels: &[usize],
    apart: &dyn Fn(Pair) -> bool,
) -> Result<Vec<Row>, Unfitted> {
    let model = Model::new(levels, apart);
    let every = every_level(levels);
    let implied: Vec<Pair> = chosen::<2>(&every, &[])
        .into_iter()
        .filter(|&[earlier, later]| {
            !model.apart(earlier, later)
                && model
                    .first(&holding(levels.len(), &[earlier, later]))
                    .is_none()
        })
        .map(|[earlier, later]| Pair { earlier, later })
        .collect();
    if !implied.is_empty() {
        return Err(Unfitted { implied });
    }
    if levels.len() < STRENGTH {
        return Ok(model.every());
    }
    // Each interaction a valid whole row holds, by its last factor, with the
    // first such row.
    let mut wanted: Vec<BTreeMap<[Level; STRENGTH], Row>> = vec![BTreeMap::new(); levels.len()];
    for interaction in chosen::<STRENGTH>(&every, &[]) {
        let pairs = chosen::<2>(&interaction, &[]);
        if pairs.iter().any(|&[one, other]| model.apart(one, other)) {
            continue;
        }
        if let Some(whole) = model.first(&holding(levels.len(), &interaction)) {
            let last = interaction[STRENGTH - 1];
            wanted[last.factor].insert(interaction, whole);
        }
    }
    let mut rows: Vec<Growing> = std::mem::take(&mut wanted[STRENGTH - 1])
        .into_iter()
        .map(|(interaction, whole)| Growing {
            held: holding(levels.len(), &interaction),
            whole,
        })
        .collect();
    for (factor, &count) in levels.iter().enumerate().skip(STRENGTH) {
        let wanted = &mut wanted[factor];
        across(&mut rows, factor, count, wanted, &model);
        down(&mut rows, factor, wanted, &model);
    }
    Ok(rows.into_iter().map(|row| row.whole).collect())
}

/// A row of `count` factors holding exactly `levels`.
fn holding(count: usize, levels: &[Level]) -> Vec<Option<usize>> {
    let mut held = vec![None; count];
    for each in levels {
        held[each.factor] = Some(each.level);
    }
    held
}

/// Every level of every one of `levels`, in their order.
fn every_level(levels: &[usize]) -> Vec<Level> {
    levels
        .iter()
        .enumerate()
        .flat_map(|(factor, &count)| (0..count).map(move |level| Level { factor, level }))
        .collect()
}

/// Every choice of `N` levels, each of a later factor than the one before:
/// some of `from` -- levels in the order of their factors -- and after them
/// all of `last`, whose factors come after every factor of `from`. The
/// choices in their order: by their first levels, then by their second,
/// and on.
fn chosen<const N: usize>(from: &[Level], last: &[Level]) -> Vec<[Level; N]> {
    /// The choices that begin with `taken`, the rest drawn from `from`.
    fn grow<const N: usize>(
        from: &[Level],
        last: &[Level],
        taken: &mut Vec<Level>,
        every: &mut Vec<[Level; N]>,
    ) {
        if taken.len() + last.len() == N {
            let whole: Vec<Level> = taken.iter().chain(last).copied().collect();
            every.push(std::array::from_fn(|index| whole[index]));
            return;
        }
        for (at, level) in from.iter().enumerate() {
            if taken
                .last()
                .is_none_or(|before| before.factor < level.factor)
            {
                taken.push(*level);
                grow(&from[at + 1..], last, taken, every);
                taken.pop();
            }
        }
    }
    let mut every = Vec::new();
    grow(from, last, &mut Vec::with_capacity(N), &mut every);
    every
}

/// The interactions `row` would hold with `factor` at `level`: that level
/// after levels of earlier factors it holds, as many as the strength asks.
fn interactions<const STRENGTH: usize>(
    row: &[Option<usize>],
    factor: usize,
    level: usize,
) -> Vec<[Level; STRENGTH]> {
    let earlier: Vec<Level> = row
        .iter()
        .take(factor)
        .enumerate()
        .filter_map(|(earlier, held)| {
            held.map(|level| Level {
                factor: earlier,
                level,
            })
        })
        .collect();
    chosen(&earlier, &[Level { factor, level }])
}

/// Each row given the level of `factor` that covers the most interactions
/// `wanted`, the lowest of those that cover as many, among the levels that
/// leave it a valid whole row: the levels ranked above the one its whole
/// row holds are tried in their rank, and where none leaves it one, that
/// level, which leaves it the same whole row.
fn across<const STRENGTH: usize>(
    rows: &mut [Growing],
    factor: usize,
    count: usize,
    wanted: &mut BTreeMap<[Level; STRENGTH], Row>,
    model: &Model<'_>,
) {
    for row in rows {
        let mut ranked: Vec<usize> = (0..count).collect();
        ranked.sort_by_cached_key(|level| {
            let covered = interactions::<STRENGTH>(&row.held, factor, *level)
                .iter()
                .filter(|interaction| wanted.contains_key(*interaction))
                .count();
            (Reverse(covered), *level)
        });
        let kept = row.whole[factor];
        let better = ranked
            .into_iter()
            .take_while(|level| *level != kept)
            .find_map(|level| model.with(&row.held, &[Level { factor, level }]));
        match better {
            Some(grown) => *row = grown,
            None => row.held[factor] = Some(kept),
        }
        let level = row.whole[factor];
        for interaction in interactions::<STRENGTH>(&row.held, factor, level) {
            wanted.remove(&interaction);
        }
    }
}

/// A row for each interaction still `wanted`, sharing one that holds each
/// of its levels already or no level of that factor yet -- at strength two,
/// one that holds its later level and no level of its earlier factor --
/// where that one can take it.
fn down<const STRENGTH: usize>(
    rows: &mut Vec<Growing>,
    factor: usize,
    wanted: &mut BTreeMap<[Level; STRENGTH], Row>,
    model: &Model<'_>,
) {
    while let Some((interaction, whole)) = wanted.pop_first() {
        let shared = rows.iter().enumerate().find_map(|(index, row)| {
            interaction
                .iter()
                .all(|each| row.held[each.factor].is_none_or(|held| held == each.level))
                .then(|| model.with(&row.held, &interaction))
                .flatten()
                .map(|grown| (index, grown))
        });
        let index = if let Some((index, grown)) = shared {
            rows[index] = grown;
            index
        } else {
            let held = holding(model.levels.len(), &interaction);
            rows.push(Growing { held, whole });
            rows.len() - 1
        };
        let later = interaction[STRENGTH - 1];
        for covered in interactions::<STRENGTH>(&rows[index].held, factor, later.level) {
            wanted.remove(&covered);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::ops::RangeInclusive;

    use proptest::collection::vec;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, proptest};
    use proptest::sample::select;

    use super::{Level, Model, Pair, Unfitted, rows};

    /// A pair apart as factor `a`, level `x`, factor `b`, level `y`.
    type Apart = (usize, usize, usize, usize);

    /// The pair of factor `a` at level `x` and factor `b` at `y`.
    pub(crate) fn pair(a: usize, x: usize, b: usize, y: usize) -> Pair {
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

    /// The pairs `row` holds, the earlier factor's level first.
    pub(crate) fn held(row: &[usize]) -> Vec<Pair> {
        (0..row.len())
            .flat_map(|a| (a + 1..row.len()).map(move |b| pair(a, row[a], b, row[b])))
            .collect()
    }

    /// Every valid whole row of `levels`, in their order: every
    /// combination, enumerated, that holds no pair `apart` keeps apart.
    pub(crate) fn valid(levels: &[usize], apart: &dyn Fn(Pair) -> bool) -> Vec<Vec<usize>> {
        let mut every: Vec<Vec<usize>> = vec![Vec::new()];
        for &count in levels {
            every = every
                .into_iter()
                .flat_map(|row| {
                    (0..count).map(move |level| {
                        let mut longer = row.clone();
                        longer.push(level);
                        longer
                    })
                })
                .collect();
        }
        every
            .into_iter()
            .filter(|row| held(row).into_iter().all(|each| !apart(each)))
            .collect()
    }

    /// The oracle: every pair not apart that no valid whole row holds,
    /// found among every combination of `levels` that holds no pair apart
    /// ([`valid`]). No rows hold every pair not apart exactly where it
    /// finds one.
    pub(crate) fn implied(levels: &[usize], apart: &dyn Fn(Pair) -> bool) -> Vec<Pair> {
        let valid = valid(levels, apart);
        let mut left = Vec::new();
        for a in 0..levels.len() {
            for x in 0..levels[a] {
                for b in a + 1..levels.len() {
                    for y in 0..levels[b] {
                        let each = pair(a, x, b, y);
                        if !apart(each) && !valid.iter().any(|row| row[a] == x && row[b] == y) {
                            left.push(each);
                        }
                    }
                }
            }
        }
        left
    }

    /// Verifies: REQ-TEST-623. Technique: combinatorial, boundary. Oracle: specification.
    ///
    /// Over factor counts of one to sixteen and one to five levels: the
    /// definition of a pairwise covering ([`as_it_should`]), each row's
    /// levels within their factor's count, and a row count between the two
    /// largest factors' product and every combination's.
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
        assert_eq!(rows(&[1], &none), Ok(vec![vec![0]]));
        assert_eq!(rows(&[1, 1, 1], &none), Ok(vec![vec![0, 0, 0]]));
    }

    /// Verifies: REQ-TEST-623. Technique: combinatorial. Oracle: specification.
    ///
    /// Worked out by hand. Three factors of two levels: each row of the
    /// first two takes the third factor's level that covers the most pairs
    /// not covered yet, the lower of two that cover as many -- the four
    /// rows of the orthogonal array, no row added. Where the third factor
    /// has a level more, the pairs of it left get rows: a row of its own
    /// for the first, which a later pair of the same level shares where
    /// the row holds no level of that pair's earlier factor yet, and not
    /// where the row's level is apart from it.
    #[test]
    fn each_row_takes_the_level_that_covers_most_and_the_pairs_left_get_rows() {
        let none = |_: Pair| false;
        assert_eq!(
            rows(&[2, 2, 2], &none),
            Ok(vec![
                vec![0, 0, 0],
                vec![0, 1, 1],
                vec![1, 0, 1],
                vec![1, 1, 0]
            ])
        );
        // The four rows take 2=0, 2=1, 2=1 and 2=0; left are the pairs of
        // 2=2. 0=0 2=2 gets a row, 0=1 2=2 another, as the first holds
        // 0=0; 1=0 2=2 shares the first, 1=1 2=2 the second.
        assert_eq!(
            rows(&[2, 2, 3], &none),
            Ok(vec![
                vec![0, 0, 0],
                vec![0, 1, 1],
                vec![1, 0, 1],
                vec![1, 1, 0],
                vec![0, 0, 2],
                vec![1, 1, 2],
            ])
        );
        // 0=0 apart from 1=1: the first two make (0,0) (1,0) (1,1). (0,0)
        // takes 2=0 (two pairs; 2=1 too, the lower first); (1,0) takes
        // 2=1 (two pairs to 2=0's one); (1,1) takes 2=0 (two pairs). Left:
        // 0=0 2=1, a row of its own, and 1=1 2=1, which cannot join it,
        // being apart from its 0=0 -- a row of its own, whose first factor
        // the first level that fits fills.
        let apart = |each: Pair| each == pair(0, 0, 1, 1);
        assert_eq!(
            rows(&[2, 2, 2], &apart),
            Ok(vec![
                vec![0, 0, 0],
                vec![1, 0, 1],
                vec![1, 1, 0],
                vec![0, 0, 1],
                vec![1, 1, 1],
            ])
        );
    }

    /// Verifies: REQ-TEST-623. Technique: partition. Oracle: specification.
    ///
    /// A pair apart among the first two factors, in the middle and at the
    /// end: in no row, and every other pair still in one.
    #[test]
    fn a_pair_kept_apart_is_in_no_row_and_every_other_pair_still_is() {
        let levels = [3, 3, 3, 3, 2];
        let apart =
            |each: Pair| [pair(0, 0, 1, 0), pair(1, 2, 3, 0), pair(0, 2, 4, 1)].contains(&each);
        let found = rows(&levels, &apart).expect("the pairs apart imply no other");
        assert!(as_it_should(&levels, &found, &apart), "{found:?}");
    }

    /// Verifies: REQ-TEST-623. Technique: partition. Oracle: specification.
    ///
    /// A pair has one form, whichever order its levels are named in, and two
    /// levels of one factor are no pair; it is said by its two levels.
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
        assert_eq!(pair.to_string(), "1=4 3=1");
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

    /// Verifies: REQ-TEST-623. Technique: partition, boundary. Oracle: specification.
    ///
    /// Pairs apart that leave a pair not apart in no valid row are said,
    /// every such pair, never answered with rows that break them: a level
    /// apart from every level of one factor, a single level of the first
    /// factor apart from every level of the third, which leaves no valid
    /// row at all, and the first of twenty factors' level apart from every
    /// level of the last. And where no pair is left wanted -- two factors
    /// whose every pair is apart -- there are no rows, which hold every
    /// pair not apart. Each worked out by hand.
    #[test]
    fn pairs_the_pairs_apart_leave_in_no_row_are_said_every_one() {
        // The first factor's second level is apart from both of the
        // second's: no valid row holds it, nor either of its pairs with the
        // third factor.
        let both = |each: Pair| {
            each.earlier()
                == Level {
                    factor: 0,
                    level: 1,
                }
                && each.later().factor == 1
        };
        let refused = rows(&[2, 2, 2], &both).expect_err("no row holds 0=1");
        assert_eq!(
            refused,
            Unfitted {
                implied: vec![pair(0, 1, 2, 0), pair(0, 1, 2, 1)],
            }
        );
        assert_eq!(
            refused.to_string(),
            "the pairs apart leave no row for 0=1 2=0, 0=1 2=1"
        );
        // The first factor's one level apart from every level of the
        // third: no valid row at all, so every pair not apart is said.
        let third = |each: Pair| each.later().factor == 2 && each.earlier().factor == 0;
        assert_eq!(
            rows(&[1, 1, 2], &third),
            Err(Unfitted {
                implied: vec![pair(0, 0, 1, 0), pair(1, 0, 2, 0), pair(1, 0, 2, 1)],
            })
        );
        // Every pair apart: nothing is wanted, and no rows hold it.
        let every = |_: Pair| true;
        assert_eq!(rows(&[2, 2], &every), Ok(Vec::<Vec<usize>>::new()));
        assert_eq!(rows(&[2, 3, 2], &every), Ok(Vec::<Vec<usize>>::new()));
        // Twenty factors of three levels, the first's 0 apart from every
        // level of the last: each of its pairs with the eighteen between is
        // in no valid row, and said at once -- the search never tries the
        // levels of the factors between, which no pair apart joins to it.
        let last = |each: Pair| {
            each.earlier()
                == Level {
                    factor: 0,
                    level: 0,
                }
                && each.later().factor == 19
        };
        let between: Vec<Pair> = (1..19)
            .flat_map(|factor| (0..3).map(move |level| pair(0, 0, factor, level)))
            .collect();
        assert_eq!(rows(&[3; 20], &last), Err(Unfitted { implied: between }));
        // Of two factors alone, a pair apart is simply in no row.
        let first = |each: Pair| each == pair(0, 0, 1, 0);
        assert_eq!(rows(&[1, 2], &first), Ok(vec![vec![0, 1]]));
    }

    /// Verifies: REQ-TEST-623. Technique: partition. Oracle: specification.
    ///
    /// Worked out by hand: each of the first factor's 0, the second's 0
    /// and the third's 0 is apart from another level of the fourth, so a
    /// row holding all three has no level of the fourth. The row 0=0 1=0
    /// covers as many pairs with 2=0 as with 2=1, and the lower would be
    /// taken; it takes 2=1, which leaves it the whole row 0 0 1 2. The
    /// row 1=1 then takes 2=1 too, and the fourth factor's pairs left get
    /// rows of their own, which later pairs share.
    #[test]
    fn a_row_is_grown_only_by_a_level_that_leaves_it_a_valid_whole_row() {
        let levels = [2, 2, 2, 3];
        let apart =
            |each: Pair| [pair(0, 0, 3, 0), pair(1, 0, 3, 1), pair(2, 0, 3, 2)].contains(&each);
        let found = rows(&levels, &apart).expect("the pairs apart imply no other");
        assert_eq!(
            found,
            vec![
                vec![0, 0, 1, 2],
                vec![0, 1, 0, 1],
                vec![1, 0, 0, 0],
                vec![1, 1, 1, 0],
                vec![1, 1, 1, 1],
                vec![1, 1, 1, 2],
            ]
        );
        assert!(as_it_should(&levels, &found, &apart), "{found:?}");
    }

    /// Verifies: REQ-TEST-623. Technique: partition. Oracle: specification.
    ///
    /// Of the class of factor sets on which a greedy growth meets a row it
    /// cannot finish, the sets on which the growth once chose, for a row, a
    /// level beside which a later factor had none (archreview-r72, strand
    /// P, run 2 on atomos-build17, 2026-12-26): pairs apart that imply no
    /// other, so rows hold every pair not apart, and the rows are made.
    #[test]
    fn the_sets_a_greedy_level_once_left_unfinished_get_rows() {
        let sets: [(&[usize], &[Apart]); 5] = [
            (
                &[3, 3, 3, 2, 2],
                &[
                    (0, 2, 1, 2),
                    (0, 2, 2, 2),
                    (1, 0, 3, 1),
                    (1, 1, 4, 0),
                    (1, 2, 4, 1),
                ],
            ),
            (
                &[3, 3, 3, 2],
                &[(0, 0, 3, 0), (0, 1, 1, 1), (1, 0, 2, 0), (1, 2, 3, 0)],
            ),
            (
                &[3, 3, 2, 3, 1],
                &[
                    (0, 1, 3, 2),
                    (0, 2, 1, 0),
                    (0, 2, 1, 1),
                    (1, 0, 3, 0),
                    (1, 1, 3, 1),
                    (2, 1, 3, 1),
                ],
            ),
            (
                &[3, 3, 3, 3, 2],
                &[
                    (0, 0, 1, 0),
                    (0, 0, 1, 1),
                    (0, 1, 3, 2),
                    (0, 2, 4, 1),
                    (1, 0, 2, 1),
                    (1, 1, 3, 1),
                    (2, 0, 3, 0),
                ],
            ),
            (
                &[3, 3, 3, 3, 3],
                &[
                    (0, 0, 4, 0),
                    (0, 0, 4, 2),
                    (0, 1, 2, 1),
                    (0, 1, 2, 2),
                    (0, 2, 1, 2),
                    (0, 2, 3, 0),
                    (2, 2, 3, 2),
                    (2, 2, 4, 2),
                    (3, 0, 4, 0),
                ],
            ),
        ];
        for (levels, apart) in sets {
            let apart: Vec<Pair> = apart.iter().map(|&(a, x, b, y)| pair(a, x, b, y)).collect();
            let is_apart = |each: Pair| apart.contains(&each);
            assert_eq!(implied(levels, &is_apart), Vec::new(), "{levels:?}");
            let found = rows(levels, &is_apart).expect("the pairs apart imply no other");
            assert!(
                as_it_should(levels, &found, &is_apart),
                "{levels:?}: {found:?}"
            );
        }
    }

    /// Verifies: REQ-TEST-623. Technique: boundary. Oracle: specification.
    ///
    /// Worked out by hand. The search counts each level it places and
    /// gives up past its limit: two factors of two levels, nothing apart,
    /// take two placings, which a limit of two allows and one does not.
    #[test]
    fn the_search_counts_each_level_it_places_and_gives_up_past_its_limit() {
        let none = |_: Pair| false;
        let mut model = Model::new(&[2, 2], &none);
        model.limit = 2;
        assert_eq!(model.first(&[None, None]), Some(vec![0, 0]));
        assert_eq!(model.placed.get(), 2);
        model.placed.set(0);
        model.limit = 1;
        assert_eq!(model.first(&[None, None]), None);
    }

    /// Verifies: REQ-TEST-623. Technique: boundary. Oracle: specification.
    ///
    /// Worked out by hand. Twenty factors of three levels, joined into one
    /// part by a chain of pairs apart -- each factor's 2 apart from the
    /// next one's -- and the first's 0 apart from every level of the last.
    /// A row holding the first's 0 is refused before the search places a
    /// level, never after it has tried every level of the eighteen factors
    /// between, some 3^17 placings; a row holding the first's 1 takes one
    /// placing for each factor it does not hold. Bounded by a count of
    /// placings, not by the clock.
    #[test]
    fn a_held_level_that_leaves_a_factor_no_level_is_refused_before_the_search() {
        let chain = |each: Pair| {
            let (earlier, later) = (each.earlier(), each.later());
            (earlier
                == Level {
                    factor: 0,
                    level: 0,
                }
                && later.factor == 19)
                || (later.factor == earlier.factor + 1 && earlier.level == 2 && later.level == 2)
        };
        let mut model = Model::new(&[3; 20], &chain);
        assert_eq!(model.parts, vec![(0..20).collect::<Vec<usize>>()]);
        model.limit = 1_000;
        let mut held = vec![None; 20];
        held[0] = Some(0);
        held[1] = Some(0);
        assert_eq!(model.first(&held), None);
        assert_eq!(model.placed.get(), 0);
        held[0] = Some(1);
        let mut whole = vec![0; 20];
        whole[0] = 1;
        assert_eq!(model.first(&held), Some(whole));
        assert_eq!(model.placed.get(), 18);
    }

    /// Two to five factors of one to three levels, and the pairs apart
    /// among them: each pair apart with one chance of several, from rare
    /// to most.
    pub(crate) fn factors_and_apart() -> impl Strategy<Value = (Vec<usize>, Vec<Pair>)> {
        factors_of(2..=5, 1..=3, vec![0.05, 0.12, 0.3, 0.7])
    }

    /// Lists of as many factors as `factors` allows, each of as many levels
    /// as `levels` allows, and the pairs apart among them: each pair apart
    /// with one of `chances`, drawn for the list.
    pub(crate) fn factors_of(
        factors: RangeInclusive<usize>,
        levels: RangeInclusive<usize>,
        chances: Vec<f64>,
    ) -> impl Strategy<Value = (Vec<usize>, Vec<Pair>)> {
        (vec(levels, factors), select(chances)).prop_flat_map(|(levels, chance)| {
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
                vec(proptest::bool::weighted(chance), count).prop_map(move |chosen| {
                    pairs
                        .iter()
                        .zip(chosen)
                        .filter_map(|(each, apart)| apart.then_some(*each))
                        .collect()
                }),
            )
        })
    }

    proptest! {
        // Ten thousand cases, not the tier's: the sets on which a greedy
        // level leaves a row no valid whole row are rare (archreview-r72's
        // probe drew 19 among 20,000 sets of these sizes), and the cases
        // take seconds.
        #![proptest_config(crate::properties::with_cases(10_000))]
        /// Verifies: REQ-TEST-623. Technique: property. Oracle: specification.
        ///
        /// The oracle enumerates every combination ([`implied`]).
        /// Over random factor sets up to five factors of three levels and
        /// random pairs apart: where the oracle finds every pair not apart
        /// in a valid whole row, rows that cover every pair not apart and
        /// hold no pair apart ([`as_it_should`]), the same each time;
        /// where it finds some in none, exactly those, named.
        #[test]
        fn rows_are_made_exactly_where_some_cover_and_else_the_implied_pairs_are_said(
            (levels, apart) in factors_and_apart(),
        ) {
            let is_apart = |each: Pair| apart.contains(&each);
            let left = implied(&levels, &is_apart);
            match rows(&levels, &is_apart) {
                Ok(found) => {
                    prop_assert_eq!(left, Vec::new());
                    prop_assert!(as_it_should(&levels, &found, &is_apart), "{found:?}");
                    prop_assert!(found.iter().all(|row| row.len() == levels.len()
                        && row.iter().zip(&levels).all(|(level, count)| level < count)));
                    prop_assert_eq!(Ok(found), rows(&levels, &is_apart));
                }
                Err(Unfitted { implied }) => prop_assert_eq!(implied, left),
            }
        }
    }
}
