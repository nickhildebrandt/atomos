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
//! away as each other, whose grid holds a format; and the patterns on the
//! modules of a symbol read are its own.

use std::cell::OnceCell;
use std::collections::HashMap;

use crate::Error;
use crate::decode::{self, Decoded, FormatCopies};
use crate::finder::FinderPattern;
use crate::geometry::Point;
use crate::location::{self, Conformity, Location, Placement, SearchBudget};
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
    /// One copy of the format information that reads, and the symbol
    /// read.
    EitherCopyRead,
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
/// symbol whose other copy a finger covers is read. Every symbol that
/// reads is taken before any is said not read ([`said`]), so that the
/// modules of each are its own before a group of finder-like shapes among
/// them could be said (the version-36 symbol of the kept case of
/// `tests/round_trip.rs`, its copy around the top left finder pattern
/// covered and turned by half a turn: the shapes, met first, were said,
/// and the symbol was lost). The first pass takes only groups both of
/// whose lines between the patterns are timing patterns ([`Timing`]).
const PASSES: [Pass; 3] = [
    (EVEN, Evidence::Read, Timing::Both),
    (LOPSIDED, Evidence::Read, Timing::Measured),
    (LOPSIDED, Evidence::EitherCopyRead, Timing::Measured),
];

/// A pass: how lopsided a pair may be, what its grid must hold, and which
/// of its lines between the finder patterns must be timing patterns.
type Pass = (f64, Evidence, Timing);

/// Which lines between a group's finder patterns must change as timing
/// patterns do ([`Placement::has_both_timing_patterns`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Timing {
    /// Both, as a symbol has two (ISO/IEC 18004:2015 6.3.5): the first
    /// pass, so that the reading's refinements go first to groups a
    /// symbol's two timing patterns join, before those whose second line
    /// runs through data -- a pattern of a symbol with finder-like shapes
    /// of its data, or with patterns of the symbol beside it (two of
    /// versions 39 and 23, turned by half a turn four modules apart, at
    /// the frame's edge: such groups took the refinements, and one was
    /// not found).
    Both,
    /// The one the version is measured by: the later passes, which take a
    /// symbol whose other timing pattern is damaged.
    Measured,
}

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
/// the three make a symbol [`Placement::located`] finds, and the matrix
/// sampled there holds what each of [`PASSES`], and then [`said`], asks.
/// Each pattern is in one symbol at most -- so that in a sheet of symbols
/// side by side, a group across two of them, as square as the true one,
/// takes no pattern from it --, and a pattern on the modules of a symbol
/// found joins no group said not read, nor is one said whose modules cover
/// a finder pattern of a symbol found: the standard keeps a quiet zone of
/// four modules around each symbol (ISO/IEC 18004:2015 6.3.8), so such a
/// pattern is a finder-like shape of the symbol's data. A group that reads
/// is a symbol wherever it lies -- a code printed inside another, as
/// "double" codes are, reads through the outer one's correction.
/// The most even pair of neighbours is tried first, and among equally even
/// ones the nearest. All groups of a reading share one [`SearchBudget`],
/// and a group is located once: a later pass judges the grids an earlier
/// one sampled -- located again, its own alignment pattern would be taken.
/// Three patterns whose grid holds no format that reads are not told apart
/// from three finder-like shapes that happen to lie so, and are no symbol.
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
    let mut taken = Taken::of(patterns);
    let mut groups = Groups::new();
    for pass in PASSES {
        for (corner, pattern) in patterns.iter().enumerate() {
            if taken.symbols.len() == MOST {
                break;
            }
            if !taken.is_free(corner, pass.1) {
                continue;
            }
            if let Some(candidate) = grouped(
                raster,
                patterns,
                (corner, pattern),
                pass,
                &taken,
                (budget, &mut groups),
            ) {
                taken.take(patterns, candidate);
            }
        }
    }
    said(raster, patterns, &mut taken, (budget, &mut groups));
    taken.symbols
}

/// The symbols of the patterns left whose grid holds one copy of the
/// format but does not read -- a symbol damaged past its correction, or
/// seen at an angle its grid is not sampled well at; every grid that reads
/// was taken by [`PASSES`] --, said while fewer than [`MOST`] are: of the
/// group each pattern would make, the one whose function patterns the
/// image holds best first ([`Location::conformity`]), not the first the
/// scan meets, so that a symbol is said before a group across it and
/// another, or of its patterns and the shapes of its data, takes its
/// patterns (two codes turned by 27.6 and 237.4 degrees, neither read: a
/// group of a pattern of the one and two of the other, its function
/// patterns no better than chance, was met first, said, and took patterns
/// of both). A group's agreement is taken once: at most one a group
/// placed, as many as [`MOST_REFINEMENTS`](location::MOST_REFINEMENTS)
/// allows, each of a cost the highest version bounds. One copy reads in
/// most grids of three finder-like shapes as well (56 per cent of random
/// words a copy), so such shapes outside every symbol found are still
/// said as a symbol not read; no payload is taken from them.
fn said(
    raster: &mut Raster,
    patterns: &[FinderPattern],
    taken: &mut Taken,
    (budget, groups): (&mut SearchBudget, &mut Groups),
) {
    let mut conformities: HashMap<[usize; 3], Conformity> = HashMap::new();
    while taken.symbols.len() < MOST {
        let mut best: Option<(Candidate, Conformity)> = None;
        for (corner, pattern) in patterns.iter().enumerate() {
            if !taken.is_free(corner, Evidence::Format) {
                continue;
            }
            let Some(candidate) = grouped(
                raster,
                patterns,
                (corner, pattern),
                (LOPSIDED, Evidence::Format, Timing::Measured),
                taken,
                (budget, groups),
            ) else {
                continue;
            };
            let conformity = *conformities
                .entry(candidate.key)
                .or_insert_with(|| candidate.found.location.conformity(raster));
            let better = best
                .as_ref()
                .is_none_or(|(_, held)| conformity.compared(*held).is_gt());
            if better {
                best = Some((candidate, conformity));
            }
        }
        let Some((candidate, _)) = best else {
            return;
        };
        taken.take(patterns, candidate);
    }
}

/// What the passes of one reading have taken so far.
struct Taken {
    /// Whether each pattern is one of the three of a symbol found.
    cornered: Vec<bool>,
    /// Whether each pattern lies on the modules of a symbol found.
    covered: Vec<bool>,
    /// The symbols found, in the order they were taken.
    symbols: Vec<Result<Decoded, Error>>,
    /// The centres of the three patterns of each symbol found.
    corners: Vec<Point>,
}

impl Taken {
    /// Nothing taken yet of `patterns`.
    fn of(patterns: &[FinderPattern]) -> Self {
        Self {
            cornered: vec![false; patterns.len()],
            covered: vec![false; patterns.len()],
            symbols: Vec::new(),
            corners: Vec::new(),
        }
    }

    /// Whether the pattern at `index` may join a group taken on
    /// `evidence`: no pattern of a symbol found ever, and one on its
    /// modules only where the group must read.
    fn is_free(&self, index: usize, evidence: Evidence) -> bool {
        let cornered = self.cornered.get(index).copied().unwrap_or(true);
        let covered = self.covered.get(index).copied().unwrap_or(true);
        !cornered && (!covered || evidence != Evidence::Format)
    }

    /// Whether the modules at `location` cover the centre of a finder
    /// pattern of a symbol found.
    fn overlapped_by(&self, location: &Location) -> bool {
        self.corners.iter().any(|centre| location.covers(*centre))
    }

    /// The symbol `candidate` taken: its three patterns are its own, and
    /// every pattern its modules cover joins no group said not read.
    fn take(&mut self, patterns: &[FinderPattern], candidate: Candidate) {
        let Candidate { key, found } = candidate;
        self.corners.extend(
            key.iter()
                .filter_map(|index| patterns.get(*index))
                .map(|pattern| pattern.centre),
        );
        let flags = self.cornered.iter_mut().zip(self.covered.iter_mut());
        for ((cornered, covered), (index, pattern)) in flags.zip(patterns.iter().enumerate()) {
            *cornered |= key.contains(&index);
            *covered |= found.location.covers(pattern.centre);
        }
        self.symbols.push(found.read);
    }
}

/// A grid sampled: the symbol's location, the matrix of its modules
/// sampled there, and what it reads as, once asked.
struct Grid {
    /// Where the symbol lies.
    location: Location,
    /// Its modules.
    matrix: Matrix,
    /// What the matrix reads as, or why it does not: read once, whichever
    /// pass asks first.
    read: OnceCell<Result<Decoded, Error>>,
}

impl Grid {
    /// What the matrix reads as, or why it does not.
    fn read(&self) -> &Result<Decoded, Error> {
        self.read.get_or_init(|| decode::decoded(&self.matrix))
    }
}

/// A symbol found: read, or the reason it was not, and where it lies.
struct Found {
    /// What it reads as, or why it does not read.
    read: Result<Decoded, Error>,
    /// Where it lies.
    location: Location,
}

/// A group a pass would take: its patterns, below the corner, the corner,
/// beside it, and the symbol they make.
struct Candidate {
    /// Its patterns' places in the list.
    key: [usize; 3],
    /// The symbol.
    found: Found,
}

/// A group tried: where it lies, and the grid sampled at each place of
/// its alignment pattern tried so far -- `None` where the place made no
/// homography.
struct Tried {
    /// Its placement; `None` where its patterns make no symbol.
    placement: Option<Placement>,
    /// The grids sampled, in the placement's order.
    grids: Vec<Option<Grid>>,
}

impl Tried {
    /// The symbol one of its grids holds, where one holds `evidence` of
    /// one -- in the placement's order, each place refined and sampled
    /// only when the ones before it hold none, a refinement taken from
    /// `budget` --: read, or, where the evidence is the format alone and no
    /// grid reads, the first one's reason; with the location of the grid
    /// it was judged by.
    fn judged(
        &mut self,
        raster: &Raster,
        evidence: Evidence,
        budget: &mut SearchBudget,
    ) -> Option<Found> {
        let placement = self.placement.as_ref()?;
        let copies = match evidence {
            Evidence::Read => FormatCopies::Both,
            Evidence::EitherCopyRead | Evidence::Format => FormatCopies::Either,
        };
        let mut refused = None;
        for place in 0..placement.places() {
            if place == self.grids.len() {
                if !budget.has_refinement() {
                    break;
                }
                let grid = placement
                    .located(raster, place, budget)
                    .map(|location| Grid {
                        matrix: location.sampled(raster),
                        location,
                        read: OnceCell::new(),
                    });
                self.grids.push(grid);
            }
            let Some(Some(grid)) = self.grids.get(place) else {
                continue;
            };
            if !decode::has_format(&grid.matrix, copies) {
                continue;
            }
            let found = || Found {
                read: grid.read().clone(),
                location: grid.location.clone(),
            };
            match grid.read() {
                Ok(_) => return Some(found()),
                Err(_) if evidence == Evidence::Format => {
                    refused = refused.or_else(|| Some(found()));
                }
                Err(_) => {}
            }
        }
        refused
    }
}

/// The groups tried in one image, by their patterns: below the corner,
/// the corner, beside it.
type Groups = HashMap<[usize; 3], Tried>;

/// The group whose corner is the pattern at `corner` the pass would take:
/// a pair of its neighbours within the pass's lopsidedness, free for the
/// pass's evidence in `taken` ([`Taken::is_free`]), whose lines between
/// the patterns are the timing patterns the pass asks, and whose grid
/// holds the pass's evidence -- one not read only where its modules cover
/// no pattern of a symbol `taken`. A group that reads is taken before one
/// that only holds a format, the first of those where none reads. A group
/// is placed once and kept in `groups`, so that a later pass judges its
/// grids again -- placed anew, its own alignment pattern would be taken.
fn grouped(
    raster: &mut Raster,
    patterns: &[FinderPattern],
    (corner, pattern): (usize, &FinderPattern),
    (lopsidedness, evidence, timing): Pass,
    taken: &Taken,
    (budget, groups): (&mut SearchBudget, &mut Groups),
) -> Option<Candidate> {
    let candidates = ranked_pairs(patterns, corner, lopsidedness)
        .into_iter()
        .filter_map(|(below, beside)| {
            Some((below, beside, patterns.get(below)?, patterns.get(beside)?))
        });
    let mut refused = None;
    for (below, beside, below_pattern, beside_pattern) in candidates {
        if !taken.is_free(below, evidence) || !taken.is_free(beside, evidence) {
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
        if timing == Timing::Both
            && !tried
                .placement
                .as_ref()
                .is_some_and(Placement::has_both_timing_patterns)
        {
            continue;
        }
        match tried.judged(raster, evidence, budget) {
            Some(found) if found.read.is_err() && taken.overlapped_by(&found.location) => {}
            Some(found) if found.read.is_ok() => return Some(Candidate { key, found }),
            Some(found) => refused = refused.or(Some(Candidate { key, found })),
            None => {}
        }
    }
    refused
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
    use atomos_syscall_process::random::Seeded;

    use super::{
        EVEN, Evidence, Groups, LOPSIDED, Neighbour, Taken, Timing, Tried, grouped, neighbours,
        ranked_pairs, symbols, symbols_within,
    };
    use crate::codewords;
    use crate::decode::{self, FormatCopies};
    use crate::encode::{Segment, Symbol, encode};
    use crate::finder::{self, FinderPattern};
    use crate::format::format_places;
    use crate::geometry::Point;
    use crate::location::{self, SearchBudget};
    use crate::raster::Raster;
    use crate::{Error, ErrorCorrectionLevel, Part};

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
        assert!(tried.judged(&raster, Evidence::Read, &mut budget).is_none());
        assert_eq!(
            tried.grids.len(),
            1,
            "the second place has no refinement left"
        );
        let read = tried
            .judged(&raster, Evidence::Format, &mut budget)
            .expect("one copy reads")
            .read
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

    /// The seed of the kept case's payload: the first seed from nought
    /// whose symbol -- version 36 at level H, mask 6, the first of three
    /// parts, and 996 bytes drawn from `Seeded` -- has three finder-like
    /// shapes in its data that the five tests below hold to what they
    /// assert, found by a search over seeds in this module's test build
    /// with those tests as its predicate (the case the property of
    /// `tests/round_trip.rs` once found, drawn anew from the workspace's
    /// one generator, CONTRIBUTING.md §5d rule 28).
    const SHAPES_SEED: u64 = 138_954;

    /// The shapes as a pass groups them, by their place among the six
    /// patterns a scan finds: below, corner and beside.
    const SHAPES: [usize; 3] = [3, 2, 4];

    /// The symbol whose data has three finder-like shapes ([`SHAPES_SEED`]).
    fn version_36_with_shapes() -> (Vec<u8>, Symbol) {
        let mut stream = Seeded::new(SHAPES_SEED);
        let payload: Vec<u8> = (0..996).map(|_| stream.draw().to_be_bytes()[0]).collect();
        let part = Part {
            index: 0,
            total: 3,
            parity: 114,
        };
        let segments = [
            Segment::part(part).expect("a part"),
            Segment::bytes(&payload),
        ];
        let symbol = encode(&segments, ErrorCorrectionLevel::High, Some(6)).expect("it fits");
        assert_eq!(symbol.version(), 36);
        (payload, symbol)
    }

    /// The raster of `symbol`, three pixels a module, in its quiet zone of
    /// four, dark where `dark` says of a module.
    fn drawn(symbol: &Symbol, dark: impl Fn(usize, usize) -> bool) -> Raster {
        let side = symbol.side();
        let pixels = (side + 8) * 3;
        Raster::new(pixels, pixels, |x, y| {
            let (column, row) = ((x / 3).wrapping_sub(4), (y / 3).wrapping_sub(4));
            column < side && row < side && dark(row, column)
        })
    }

    /// The finder patterns of `raster` and, at places 2, 3 and 4, the
    /// three shapes of the version-36 symbol's data -- the group of them,
    /// below, corner and beside, placed and sampled as a pass would,
    /// holds one copy of a format: before the patterns on a symbol's
    /// modules were its own, it was said as a second symbol, not read.
    fn shapes_hold_a_format(raster: &mut Raster) -> Vec<FinderPattern> {
        let patterns = finder::located(raster);
        assert_eq!(patterns.len(), 6, "the three corners and three shapes");
        assert!(
            ranked_pairs(&patterns, SHAPES[1], LOPSIDED).contains(&(SHAPES[0], SHAPES[2])),
            "the shapes pair as a group's corners"
        );
        let mut copy = raster.clone();
        let mut budget = SearchBudget::of(&copy);
        let placement =
            location::placed(&mut copy, &SHAPES.map(|index| patterns[index]), &mut budget)
                .expect("the shapes locate a symbol");
        assert!(
            (0..placement.places()).any(|place| {
                placement
                    .located(&copy, place, &mut budget)
                    .is_some_and(|location| {
                        decode::has_format(&location.sampled(&copy), FormatCopies::Either)
                    })
            }),
            "a grid of the shapes holds a copy of a format"
        );
        patterns
    }

    /// Verifies: REQ-QR-4. Technique: scenario (the kept case of
    /// `tests/round_trip.rs`). Oracle: specification (ISO/IEC 18004:2015
    /// 6.3.5: no timing pattern runs between the shapes; 6.3.8: no other
    /// symbol lies on a symbol's modules).
    #[test]
    fn the_kept_case_reads_as_one_symbol_and_its_shapes_make_none() {
        let (payload, symbol) = version_36_with_shapes();
        let mut raster = drawn(&symbol, |row, column| symbol.is_dark(row, column));
        let patterns = finder::located(&mut raster);
        assert_eq!(patterns.len(), 6, "the three corners and three shapes");
        let mut budget = SearchBudget::of(&raster);
        assert!(
            location::placed(
                &mut raster.clone(),
                &SHAPES.map(|index| patterns[index]),
                &mut budget
            )
            .is_none(),
            "the lines between the shapes are no timing patterns"
        );
        let found = symbols(&mut raster, &patterns);
        let [Ok(read)] = &found[..] else {
            panic!("one symbol, read: {found:?}");
        };
        assert_eq!(read.segments.payload.bytes(), payload);
    }

    /// Verifies: REQ-QR-4. Technique: partition (a symbol's three
    /// patterns, the patterns on its modules, and the evidence asked).
    /// Oracle: specification (ISO/IEC 18004:2015 6.3.8: no other symbol
    /// lies on a symbol's modules; a symbol that reads is one).
    #[test]
    fn a_pattern_on_a_symbol_found_joins_only_a_group_that_must_read() {
        let (_, symbol) = version_36_with_shapes();
        let mut raster = drawn(&symbol, |row, column| symbol.is_dark(row, column));
        let patterns = finder::located(&mut raster);
        let (mut budget, mut groups) = (SearchBudget::of(&raster), Groups::new());
        let mut taken = Taken::of(&patterns);
        let candidate = grouped(
            &mut raster,
            &patterns,
            (0, &patterns[0]),
            (EVEN, Evidence::Read, Timing::Both),
            &taken,
            (&mut budget, &mut groups),
        )
        .expect("the symbol's own group reads");
        taken.take(&patterns, candidate);
        for (index, pattern) in patterns.iter().enumerate() {
            let own = [0, 1, 5].contains(&index);
            assert!(!taken.is_free(index, Evidence::Format), "{pattern:?}");
            assert_eq!(taken.is_free(index, Evidence::Read), !own, "{pattern:?}");
        }
        assert!(!taken.is_free(patterns.len(), Evidence::Read), "no pattern");
    }

    /// The version-36 symbol drawn with the modules of the lower half of its
    /// encoding region inverted -- from its middle row to ten modules above
    /// its bottom edge, ten in from each side --, past what Reed-Solomon
    /// mends, but for its function patterns and for the finder patterns a
    /// scan of it finds, two modules around each: its own corners, the
    /// copies of its format, its timing and version information and the
    /// shapes are outside the inverted.
    fn past_its_correction(symbol: &Symbol) -> Raster {
        let side = symbol.side();
        let mut raster = drawn(symbol, |row, column| symbol.is_dark(row, column));
        // Each pattern's centre as a module: three pixels a module, a
        // quiet zone of four.
        let centres: Vec<(usize, usize)> = finder::located(&mut raster)
            .iter()
            .filter_map(|pattern| {
                let module = |pixel: i32| usize::try_from(pixel / 3 - 4).ok();
                Some((module(pattern.centre.y)?, module(pattern.centre.x)?))
            })
            .collect();
        let damaged = |row: usize, column: usize| {
            (side / 2..side - 10).contains(&row)
                && (10..side - 10).contains(&column)
                && !codewords::is_function_module(symbol.version(), row, column)
                && centres.iter().all(|&(centre_row, centre_column)| {
                    row.abs_diff(centre_row) > 5 || column.abs_diff(centre_column) > 5
                })
        };
        drawn(symbol, |row, column| {
            symbol.is_dark(row, column) != damaged(row, column)
        })
    }

    /// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification
    /// (ISO/IEC 18004:2015 6.3.8: no other symbol lies on a symbol's
    /// modules).
    #[test]
    fn the_shapes_of_a_symbol_s_data_join_no_group_once_it_is_said_not_read() {
        let (_, symbol) = version_36_with_shapes();
        let mut raster = past_its_correction(&symbol);
        let patterns = shapes_hold_a_format(&mut raster);
        assert_eq!(symbols(&mut raster, &patterns), [Err(Error::Uncorrectable)]);
    }

    /// Verifies: REQ-QR-4. Technique: scenario. Oracle: specification
    /// (a symbol that reads is taken before any is said not read).
    #[test]
    fn a_symbol_read_by_one_copy_is_taken_before_the_shapes_of_its_data_are_said() {
        // The version-36 symbol turned by half a turn, its copy of the
        // format around the top left finder pattern all dark: it reads by
        // its other copy alone, and its corner is the last pattern a scan
        // meets, after the shapes, whose group holds a copy by chance. Said
        // first, that group would claim the symbol's own corners.
        let (payload, symbol) = version_36_with_shapes();
        let side = symbol.side();
        let [around, _] = format_places(side);
        let mut raster = drawn(&symbol, |row, column| {
            let (row, column) = (side - 1 - row, side - 1 - column);
            around.contains(&(row, column)) || symbol.is_dark(row, column)
        });
        let patterns = finder::located(&mut raster);
        assert_eq!(patterns.len(), 6, "the three corners and three shapes");
        let found = symbols(&mut raster, &patterns);
        let [Ok(read)] = &found[..] else {
            panic!("one symbol, read: {found:?}");
        };
        assert_eq!(read.segments.payload.bytes(), payload);
    }

    /// Verifies: REQ-QR-4. Technique: partition (a group whose modules
    /// cover a pattern of a symbol found, and the same group with none
    /// found; said not read, and read). Oracle: specification (ISO/IEC
    /// 18004:2015 6.3.8: no other symbol lies on a symbol's modules; a
    /// symbol that reads is one).
    #[test]
    fn a_group_said_not_read_is_not_taken_over_a_pattern_of_a_symbol_found_and_one_read_is() {
        let (_, symbol) = version_36_with_shapes();
        for (mut raster, evidence, reads) in [
            (past_its_correction(&symbol), Evidence::Format, false),
            (
                drawn(&symbol, |row, column| symbol.is_dark(row, column)),
                Evidence::Read,
                true,
            ),
        ] {
            let patterns = finder::located(&mut raster);
            let (mut budget, mut groups) = (SearchBudget::of(&raster), Groups::new());
            let mut group = |taken: &Taken| {
                grouped(
                    &mut raster,
                    &patterns,
                    (0, &patterns[0]),
                    (EVEN, evidence, Timing::Measured),
                    taken,
                    (&mut budget, &mut groups),
                )
            };
            let alone = group(&Taken::of(&patterns)).expect("the top left pattern's group");
            // Below and beside in the axes the pattern's corners were
            // measured in: the symbol's other two corners, the top right
            // first.
            assert_eq!(alone.key, [1, 0, 5], "the symbol's three corners");
            assert_eq!(
                alone.found.read.err(),
                (!reads).then_some(Error::Uncorrectable)
            );
            // A symbol found whose pattern lies on the middle module, 80 of
            // 161, of this one: three pixels a module, a quiet zone of four.
            let mut taken = Taken::of(&patterns);
            taken.corners.push(Point::new(253, 253));
            assert_eq!(
                group(&taken).map(|candidate| candidate.found.read.is_ok()),
                reads.then_some(true),
                "taken over it only where it reads"
            );
        }
    }
}
