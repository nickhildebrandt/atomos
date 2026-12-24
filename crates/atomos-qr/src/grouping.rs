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
//! away as each other, whose grid holds a format.

use std::collections::HashMap;

use crate::Error;
use crate::decode::{self, Decoded, FormatCopies};
use crate::finder::FinderPattern;
use crate::location::{self, Placement, SearchBudget};
use crate::matrix::Matrix;
use crate::raster::Raster;

/// The most symbols located in one image, as quirc bounds them.
pub(crate) const MOST: usize = 8;

/// How unequal the two distances of a group may be in the first pass:
/// their ratio within a quarter of one.
const EVEN: f64 = 0.25;

/// How unequal they may be in the later passes, for the patterns no group
/// took: within three quarters, as rqrr's pull request 58 does. A finder
/// pattern's corner one pixel off, extrapolated through its homography
/// thirty modules out, makes a true pair look lopsided by 0.39
/// (archreview-r24, an instrumented copy); that a group must read keeps
/// the wider pass from taking a false one.
const LOPSIDED: f64 = 0.75;

/// What a group's grid must hold to be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// Both copies of the format information alike, and the symbol read:
    /// its codewords corrected and its data decoded.
    Read,
    /// One copy of the format information that reads; the symbol is then
    /// read or says why not.
    Format,
}

/// The passes made, each over the patterns no group took yet: how
/// lopsided a pair may be, and what its grid must hold. A symbol read
/// first, so that a group across two symbols of a sheet, or one with a
/// finder-like shape of a symbol's data, takes no pattern of a true one
/// (a version-30 symbol at two pixels a module, its top right pattern
/// twenty pixels from such a shape: the nearer, false pair held two
/// agreeing copies of a format, and the symbol was lost -- found by
/// `decode_qr_symbol`); then one copy of the format that reads, so that a
/// symbol damaged past its correction, or whose other copy a finger
/// covers, is still found -- by then its patterns are the ones left. One
/// copy reads in most grids of three finder-like shapes as well (56 per
/// cent of random words a copy), so the last pass also says such shapes
/// as a symbol not read; it takes no payload from them.
const PASSES: [(f64, Evidence); 3] = [
    (EVEN, Evidence::Read),
    (LOPSIDED, Evidence::Read),
    (LOPSIDED, Evidence::Format),
];

/// A pattern that lies along one axis of another, and how far, in the
/// other's modules.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Neighbour {
    /// The other pattern's place in the list.
    index: usize,
    /// Its distance in modules.
    distance: f64,
}

/// The symbols the finder patterns make, at most [`MOST`], in the order
/// they are taken, each read from the matrix of its modules or the reason
/// it was not. A pattern is the corner of a symbol when one other lies
/// below it and one beside it, in its own axes, about equally far away,
/// the three make a symbol [`location::located`] finds, and the matrix
/// sampled there holds what each of [`PASSES`] asks. Each pattern is in
/// one symbol at most -- so that in a sheet of symbols side by side, a
/// group across two of them, as square as the true one, takes no pattern
/// from it --; the most even pair of neighbours is tried first, and among
/// equally even ones the nearest. All groups of a reading share one
/// [`SearchBudget`], and a group is located once: a later pass judges the
/// grids an earlier one sampled -- located again, its own alignment
/// pattern would be taken. Three patterns whose grid holds no format that
/// reads are not told apart from three finder-like shapes that happen to
/// lie so, and are no symbol.
pub(crate) fn symbols(
    raster: &mut Raster,
    patterns: &[FinderPattern],
) -> Vec<Result<Decoded, Error>> {
    let mut budget = SearchBudget::of(raster);
    symbols_within(raster, patterns, &mut budget)
}

/// [`symbols`], within `budget`.
fn symbols_within(
    raster: &mut Raster,
    patterns: &[FinderPattern],
    budget: &mut SearchBudget,
) -> Vec<Result<Decoded, Error>> {
    let mut used = vec![false; patterns.len()];
    let mut symbols = Vec::new();
    let mut groups = Groups::new();
    for pass in PASSES {
        for (corner, pattern) in patterns.iter().enumerate() {
            if symbols.len() == MOST {
                break;
            }
            if used.get(corner).copied().unwrap_or(true) {
                continue;
            }
            grouped(
                raster,
                patterns,
                (corner, pattern),
                pass,
                (&mut used, &mut symbols),
                (budget, &mut groups),
            );
        }
    }
    symbols
}

/// A group tried: where it lies, and the grid sampled at each place of
/// its alignment pattern tried so far -- `None` where the place made no
/// homography.
struct Tried {
    /// Its placement; `None` where its patterns make no symbol.
    placement: Option<Placement>,
    /// The grids sampled, in the placement's order.
    grids: Vec<Option<Matrix>>,
}

impl Tried {
    /// The symbol one of its grids holds, where one holds `evidence` of
    /// one -- in the placement's order, each place refined and sampled
    /// only when the ones before it hold none, a refinement taken from
    /// `budget` --: read, or, where the evidence is the format alone and no
    /// grid reads, the first one's reason.
    fn judged(
        &mut self,
        raster: &Raster,
        evidence: Evidence,
        budget: &mut SearchBudget,
    ) -> Option<Result<Decoded, Error>> {
        let placement = self.placement.as_ref()?;
        let mut refused = None;
        for place in 0..placement.places() {
            if place == self.grids.len() {
                if !budget.has_refinement() {
                    break;
                }
                let grid = placement
                    .located(raster, place, budget)
                    .map(|location| location.sampled(raster));
                self.grids.push(grid);
            }
            let Some(Some(matrix)) = self.grids.get(place) else {
                continue;
            };
            match evidence {
                Evidence::Read if decode::has_format(matrix, FormatCopies::Both) => {
                    if let Ok(read) = decode::decoded(matrix) {
                        return Some(Ok(read));
                    }
                }
                Evidence::Format if decode::has_format(matrix, FormatCopies::Either) => {
                    match decode::decoded(matrix) {
                        Ok(read) => return Some(Ok(read)),
                        Err(error) => refused = refused.or(Some(error)),
                    }
                }
                Evidence::Read | Evidence::Format => {}
            }
        }
        refused.map(Err)
    }
}

/// The groups tried in one image, by their patterns: below the corner,
/// the corner, beside it.
type Groups = HashMap<[usize; 3], Tried>;

/// The symbol whose corner is the pattern at `corner`, where a pair of its
/// neighbours within the pass's lopsidedness, neither `used`, makes one
/// whose grid holds the pass's evidence: pushed onto `symbols`, its three
/// patterns marked used. A group that reads is taken before one that only
/// holds a format, the first of those where none reads. A group is placed
/// once and kept in `groups`, so that a later pass judges its grids again
/// -- placed anew, its own alignment pattern would be taken.
fn grouped(
    raster: &mut Raster,
    patterns: &[FinderPattern],
    (corner, pattern): (usize, &FinderPattern),
    (lopsidedness, evidence): (f64, Evidence),
    (used, symbols): (&mut [bool], &mut Vec<Result<Decoded, Error>>),
    (budget, groups): (&mut SearchBudget, &mut Groups),
) {
    let candidates = ranked_pairs(patterns, corner, lopsidedness)
        .into_iter()
        .filter_map(|(below, beside)| {
            Some((below, beside, patterns.get(below)?, patterns.get(beside)?))
        });
    let mut refused = None;
    let mut taken = None;
    for (below, beside, below_pattern, beside_pattern) in candidates {
        if used.get(below).copied().unwrap_or(true) || used.get(beside).copied().unwrap_or(true) {
            continue;
        }
        let key = [below, corner, beside];
        let tried = groups.entry(key).or_insert_with(|| Tried {
            placement: location::placed(
                raster,
                &[*below_pattern, *pattern, *beside_pattern],
                budget,
            ),
            grids: Vec::new(),
        });
        match tried.judged(raster, evidence, budget) {
            Some(Ok(read)) => {
                taken = Some((key, Ok(read)));
                break;
            }
            Some(Err(error)) => refused = refused.or(Some((key, Err(error)))),
            None => {}
        }
    }
    if let Some((key, read)) = taken.or(refused) {
        symbols.push(read);
        // Each is the place of a pattern, below the list's length.
        for index in key {
            used[index] = true;
        }
    }
}

/// How even a pair must be to count as even as another: their
/// lopsidedness within a twentieth of each other's.
const EVENNESS_STEP: f64 = 0.05;

/// The pairs of neighbours of the pattern at `corner` -- one below it and
/// one beside it -- whose distances are within `most` lopsidedness of each
/// other, the most even first, by steps of [`EVENNESS_STEP`], and among
/// pairs as even the nearest first.
fn ranked_pairs(patterns: &[FinderPattern], corner: usize, most: f64) -> Vec<(usize, usize)> {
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
            if lopsidedness < most {
                let evenness = (lopsidedness / EVENNESS_STEP).floor();
                pairs.push((evenness, shorter + longer, first.index, second.index));
            }
        }
    }
    // A stable order: the most even first, then the nearest, and among
    // equals as found.
    pairs.sort_by(|left, right| left.0.total_cmp(&right.0).then(left.1.total_cmp(&right.1)));
    pairs
        .into_iter()
        .map(|(_, _, first, second)| (first, second))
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
    use super::{
        EVEN, Evidence, Neighbour, Tried, neighbours, ranked_pairs, symbols, symbols_within,
    };
    use crate::ErrorCorrectionLevel;
    use crate::encode::{Segment, encode};
    use crate::finder::{self, FinderPattern};
    use crate::format::format_places;
    use crate::geometry::Point;
    use crate::location::{self, SearchBudget};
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

    /// Verifies: REQ-QR-4. Technique: scenario, partition. Oracle: specification.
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

    /// Verifies: REQ-QR-4. Technique: scenario, partition. Oracle: specification.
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
        assert_eq!(ranked_pairs(&patterns, 0, EVEN), [(2, 1), (3, 1)]);
    }

    /// Verifies: REQ-QR-4. Technique: scenario, partition. Oracle: specification.
    #[test]
    fn a_pair_is_held_to_its_ratio_whichever_neighbour_is_nearer() {
        // Below at 28.5, beside at 35.5: lopsided by a fifth.
        let patterns = [pattern(0, 0, 1), pattern(0, 28, 1), pattern(35, 0, 1)];
        assert_eq!(ranked_pairs(&patterns, 0, EVEN), [(1, 2)]);
    }

    /// Verifies: REQ-QR-4. Technique: scenario, partition. Oracle: specification.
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
        let pairs = ranked_pairs(&patterns, 0, EVEN);
        assert!(pairs == [(1, 2)] || pairs == [(2, 1)], "{pairs:?}");
        assert_eq!(symbols(&mut raster, &patterns), []);
    }

    /// Verifies: REQ-QR-4. Technique: scenario, partition. Oracle: specification.
    #[test]
    fn among_pairs_as_even_the_nearest_is_tried_first() {
        // A sheet's corner: its own symbol's patterns 14.5 modules below
        // and beside, the next symbols' 29.5 -- both pairs even, the
        // nearer first; the mixed pairs are lopsided beyond a quarter.
        let patterns = [
            pattern(0, 0, 1),
            pattern(0, 29, 1),
            pattern(29, 0, 1),
            pattern(0, 14, 1),
            pattern(14, 0, 1),
        ];
        assert_eq!(ranked_pairs(&patterns, 0, EVEN), [(3, 4), (1, 2)]);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: state transition.
    /// Oracle: invariant (a place is refined only with a refinement left;
    /// a grid sampled once is judged again, never sampled anew).
    #[test]
    fn a_group_s_grids_are_sampled_while_refinements_last_and_judged_again() {
        // A version-2 symbol of four pixels a module whose copy of the
        // format around the top left pattern is all dark: no grid holds
        // both copies alike, one holds the other copy.
        let symbol = encode(
            &[Segment::bytes(b"An alignment pattern")],
            ErrorCorrectionLevel::Medium,
            None,
        )
        .expect("twenty bytes fit version 2-M");
        let side = symbol.side();
        let [around, _] = format_places(side);
        let dark = |row: usize, column: usize| {
            around.contains(&(row, column)) || symbol.is_dark(row, column)
        };
        let pixels = (side + 8) * 4;
        let mut raster = Raster::new(pixels, pixels, |x, y| {
            let (column, row) = ((x / 4).wrapping_sub(4), (y / 4).wrapping_sub(4));
            column < side && row < side && dark(row, column)
        });
        let patterns = finder::located(&mut raster);
        let [first, second, third] = patterns[..] else {
            panic!("three finder patterns, not {}", patterns.len());
        };
        let mut sorted = [first, second, third];
        sorted.sort_by_key(|pattern| (pattern.centre.x + pattern.centre.y, pattern.centre.x));
        let [corner, below, beside] = sorted;
        let area = u64::try_from(pixels * pixels).expect("a count");
        let mut budget = SearchBudget::with(area, 1);
        let mut tried = Tried {
            placement: location::placed(&mut raster, &[below, corner, beside], &mut budget),
            grids: Vec::new(),
        };
        assert_eq!(tried.judged(&raster, Evidence::Read, &mut budget), None);
        assert_eq!(
            tried.grids.len(),
            1,
            "the second place has no refinement left"
        );
        let read = tried
            .judged(&raster, Evidence::Format, &mut budget)
            .expect("one copy reads")
            .expect("the symbol reads by the other copy");
        assert_eq!(read.segments.payload.bytes(), b"An alignment pattern");
        assert_eq!(tried.grids.len(), 1, "judged on the grid sampled before");
    }

    /// Verifies: REQ-QR-4. Technique: scenario, partition. Oracle: specification.
    #[test]
    fn the_alignment_search_of_a_frame_visits_no_more_places_than_its_pixels() {
        // 32 finder patterns of two pixels a module, in four rows of eight,
        // on a checkerboard of single pixels: every corner has neighbours
        // along both axes, the timing lines measure versions with
        // alignment patterns, and the groups' spirals all draw on one
        // budget (archreview-r31 F: 160 groupings, 36.8 million places at
        // 4K before the budget was shared).
        let (width, height) = (8 * 30 + 20, 4 * 30 + 20);
        let finder = |x: usize, y: usize| {
            let (cell_x, cell_y) = (x.wrapping_sub(10) % 30, y.wrapping_sub(10) % 30);
            if x < 10 || y < 10 || x >= width - 10 || y >= height - 10 {
                return None;
            }
            let (column, row) = (cell_x / 2, cell_y / 2);
            (column < 7 && row < 7).then(|| {
                let ring = column == 0 || column == 6 || row == 0 || row == 6;
                let stone = (2..=4).contains(&column) && (2..=4).contains(&row);
                ring || stone
            })
        };
        let mut raster = Raster::new(width, height, |x, y| {
            finder(x, y).unwrap_or((x + y) % 2 == 0)
        });
        let patterns = finder::located(&mut raster);
        assert_eq!(patterns.len(), finder::MOST);
        let pixels = u64::try_from(width * height).expect("a count");
        let mut budget = SearchBudget::of(&raster);
        symbols_within(&mut raster, &patterns, &mut budget);
        assert!(budget.spent() > 0, "the groups searched");
        assert!(
            budget.spent() <= pixels,
            "{} places for {pixels} pixels",
            budget.spent()
        );
    }
}
