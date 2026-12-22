// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `identify::match_capstones` and
// `PreparedImage::find_groupings` by WanzenBug, under the MIT licence, and
// quirc's `identify.c` by Daniel Beer, under the ISC licence, whose notices
// are in this crate's ATTRIBUTION.md: the neighbours and their ranking are
// theirs. A group tested on the raster itself rather than a copy of it, a
// pattern in one symbol at most and the bound on how many symbols are
// located, as quirc keeps them, are atomos's own.

//! Finder patterns grouped into symbols: the three corners of a symbol are
//! one pattern and a neighbour along each of its two axes, about as far
//! away as each other.

use crate::finder::FinderPattern;
use crate::location::{self, Location};
use crate::raster::Raster;

/// The most symbols located in one image, as quirc bounds them.
pub(crate) const MOST: usize = 8;

/// How unequal the two distances of a group may be: their ratio within a
/// quarter of one.
const LOPSIDEDNESS: f64 = 0.25;

/// A pattern that lies along one axis of another, and how far, in the
/// other's modules.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Neighbour {
    /// The other pattern's place in the list.
    index: usize,
    /// Its distance in modules.
    distance: f64,
}

/// The symbols the finder patterns make, at most [`MOST`], in the order of
/// their corner patterns. A pattern is the corner of a symbol when one
/// other lies below it and one beside it, in its own axes, about equally
/// far away, and the three make a symbol [`location::located`] finds; each
/// pattern is in one symbol at most, the most even pair of neighbours tried
/// first.
pub(crate) fn symbols(raster: &mut Raster, patterns: &[FinderPattern]) -> Vec<Location> {
    let mut used = vec![false; patterns.len()];
    let mut symbols = Vec::new();
    for (corner, pattern) in patterns.iter().enumerate() {
        if symbols.len() == MOST {
            break;
        }
        if used.get(corner).copied().unwrap_or(true) {
            continue;
        }
        let candidates =
            ranked_pairs(patterns, corner)
                .into_iter()
                .filter_map(|(below, beside)| {
                    Some((below, beside, patterns.get(below)?, patterns.get(beside)?))
                });
        for (below, beside, below_pattern, beside_pattern) in candidates {
            if used.get(below).copied().unwrap_or(true) || used.get(beside).copied().unwrap_or(true)
            {
                continue;
            }
            if let Some(symbol) =
                location::located(raster, &[*below_pattern, *pattern, *beside_pattern])
            {
                symbols.push(symbol);
                // Each is the place of a pattern, below the list's length.
                for index in [below, corner, beside] {
                    used[index] = true;
                }
                break;
            }
        }
    }
    symbols
}

/// The pairs of neighbours of the pattern at `corner` -- one below it and
/// one beside it -- whose distances are within [`LOPSIDEDNESS`] of each
/// other, the most even first.
fn ranked_pairs(patterns: &[FinderPattern], corner: usize) -> Vec<(usize, usize)> {
    let (below, beside) = neighbours(patterns, corner);
    let mut pairs = Vec::new();
    for first in &below {
        for second in &beside {
            let (shorter, longer) = if first.distance < second.distance {
                (first.distance, second.distance)
            } else {
                (second.distance, first.distance)
            };
            let lopsidedness = (1.0 - shorter / longer).abs();
            if lopsidedness < LOPSIDEDNESS {
                pairs.push((lopsidedness, first.index, second.index));
            }
        }
    }
    // A stable order: the most even first, and among equals as found.
    pairs.sort_by(|left, right| left.0.total_cmp(&right.0));
    pairs
        .into_iter()
        .map(|(_, first, second)| (first, second))
        .collect()
}

/// The patterns below and beside the pattern at `corner`, in its own
/// axes: those whose centre lies, in its modules, off the one axis by less
/// than a fifth of its distance along it.
fn neighbours(patterns: &[FinderPattern], corner: usize) -> (Vec<Neighbour>, Vec<Neighbour>) {
    let mut below = Vec::new();
    let mut beside = Vec::new();
    let Some(pattern) = patterns.get(corner) else {
        return (below, beside);
    };
    for (index, other) in patterns.iter().enumerate() {
        if index == corner {
            continue;
        }
        let (u, v) = pattern.homography.preimage_of(other.centre);
        let (u, v) = ((u - 3.5).abs(), (v - 3.5).abs());
        if u < 0.2 * v {
            below.push(Neighbour { index, distance: v });
        }
        if v < 0.2 * u {
            beside.push(Neighbour { index, distance: u });
        }
    }
    (below, beside)
}

#[cfg(test)]
mod tests {
    use super::{Neighbour, neighbours, ranked_pairs, symbols};
    use crate::finder::{self, FinderPattern};
    use crate::geometry::Point;
    use crate::raster::Raster;

    /// An upright finder pattern of `module` pixels a module, its top
    /// left corner at `(x, y)`.
    fn pattern(x: i32, y: i32, module: i32) -> FinderPattern {
        let side = 7 * module;
        let corners = [
            Point::new(x, y),
            Point::new(x + side, y),
            Point::new(x + side, y + side),
            Point::new(x, y + side),
        ];
        FinderPattern::of_corners(corners, 10_000, 10_000).expect("an upright square")
    }

    #[test]
    fn a_pattern_s_neighbours_are_those_along_its_axes() {
        // A corner, one beside it, one below it, one diagonal to it; the
        // corner's homography is the identity, its centre at (4, 4), and
        // each other's centre half a pixel past its middle.
        let patterns = [
            pattern(0, 0, 1),
            pattern(14, 0, 1),
            pattern(0, 21, 1),
            pattern(14, 14, 1),
        ];
        let (below, beside) = neighbours(&patterns, 0);
        assert_eq!(
            below,
            [Neighbour {
                index: 2,
                distance: 21.5
            }]
        );
        assert_eq!(
            beside,
            [Neighbour {
                index: 1,
                distance: 14.5
            }]
        );
        assert_eq!(
            neighbours(&patterns, 9),
            (Vec::new(), Vec::new()),
            "no pattern there"
        );
    }

    #[test]
    fn pairs_are_ranked_most_even_first_and_lopsided_ones_left_out() {
        let patterns = [
            pattern(0, 0, 1),
            pattern(28, 0, 1),
            pattern(0, 28, 1),
            pattern(0, 32, 1),
            pattern(0, 70, 1),
        ];
        // Below: patterns 2, 3 and 4, 28.5, 32.5 and 70.5 modules away;
        // beside: pattern 1, 28.5. The pair with pattern 4 is lopsided by
        // more than a quarter.
        assert_eq!(ranked_pairs(&patterns, 0), [(2, 1), (3, 1)]);
    }

    #[test]
    fn a_pair_is_held_to_its_ratio_whichever_neighbour_is_nearer() {
        // Below at 28.5, beside at 35.5: lopsided by a fifth.
        let patterns = [pattern(0, 0, 1), pattern(0, 28, 1), pattern(35, 0, 1)];
        assert_eq!(ranked_pairs(&patterns, 0), [(1, 2)]);
    }

    #[test]
    fn three_patterns_placed_as_a_symbol_s_without_its_timing_make_none() {
        // The finder patterns of a version 1 symbol, two pixels a module,
        // and nothing between them.
        let finder = |x: usize, y: usize, left: usize, top: usize| {
            let (column, row) = (x.wrapping_sub(left) / 2, y.wrapping_sub(top) / 2);
            let inside = column < 7 && row < 7;
            let ring = column == 0 || column == 6 || row == 0 || row == 6;
            let stone = (2..=4).contains(&column) && (2..=4).contains(&row);
            inside && (ring || stone)
        };
        let mut raster = Raster::new(60, 60, |x, y| {
            finder(x, y, 8, 8) || finder(x, y, 36, 8) || finder(x, y, 8, 36)
        });
        let patterns = finder::located(&mut raster);
        assert_eq!(patterns.len(), 3);
        // One pair, the other two, in whichever of its axes the corner's
        // own pattern was measured.
        let pairs = ranked_pairs(&patterns, 0);
        assert!(pairs == [(1, 2)] || pairs == [(2, 1)], "{pairs:?}");
        assert_eq!(symbols(&mut raster, &patterns), []);
    }
}
