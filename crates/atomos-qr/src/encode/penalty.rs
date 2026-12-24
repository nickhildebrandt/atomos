// SPDX-License-Identifier: Apache-2.0
//
// From qrcodegen 1.8.0's `get_penalty_score` and `FinderPenalty` by
// Project Nayuki, under the MIT licence, whose notice is in this crate's
// ATTRIBUTION.md: the four rules and their weights, and the light border
// a finder-like pattern may lean on, are theirs; the lines cut into runs
// first, rather than a history of seven runs kept while scanning, are
// atomos's own.

//! The penalty of a masked symbol (ISO/IEC 18004:2015 section 7.8.3): the
//! mask a writer chooses is the one whose symbol scores least on four
//! rules -- runs of one colour in a line, blocks of two by two of one
//! colour, patterns along a line that look like a finder pattern, and an
//! imbalance of dark and light.

use crate::matrix::Matrix;

/// The penalty of a run of five modules of one colour in a row or a
/// column; each module more adds one.
const RUN: usize = 3;

/// The penalty of each block of two by two modules of one colour.
const BLOCK: usize = 3;

/// The penalty of each pattern dark, light, dark, light, dark in the
/// ratio 1:1:3:1:1 with four of light before or after it.
const FINDER_LIKE: usize = 40;

/// The penalty of each five per cent by which the share of dark modules
/// is farther from a half than five per cent.
const BALANCE: usize = 10;

/// The penalty of `matrix`: the four rules' sum.
pub(super) fn penalty(matrix: &Matrix) -> usize {
    let side = matrix.side();
    let rows = (0..side).map(|row| line(side, |place| matrix.is_dark(row, place)));
    let columns = (0..side).map(|column| line(side, |place| matrix.is_dark(place, column)));
    let lines: usize = rows
        .chain(columns)
        .map(|runs| same_colour(&runs) + finder_like(&runs, side))
        .sum();
    lines + blocks(matrix) + balance(matrix)
}

/// The runs of one line of `side` modules, `dark` saying each one's
/// colour: each run's colour and its length, in order.
fn line(side: usize, dark: impl Fn(usize) -> bool) -> Vec<(bool, usize)> {
    let mut runs: Vec<(bool, usize)> = Vec::new();
    for place in 0..side {
        let colour = dark(place);
        match runs.last_mut() {
            Some((last, length)) if *last == colour => *length += 1,
            _ => runs.push((colour, 1)),
        }
    }
    runs
}

/// Rule 1: each run of five or more modules of one colour, three and one
/// for each module beyond five.
fn same_colour(runs: &[(bool, usize)]) -> usize {
    runs.iter()
        .filter(|(_, length)| *length >= 5)
        .map(|(_, length)| RUN + length - 5)
        .sum()
}

/// Rule 3: each pattern of runs dark, light, dark, light, dark in the
/// ratio 1:1:3:1:1, with light four times its unit long on one side and
/// at least its unit on the other -- counted once for each side that has
/// the four. The symbol's surroundings, the quiet zone, are light: the
/// line is taken with `side` light modules before and after it.
fn finder_like(runs: &[(bool, usize)], side: usize) -> usize {
    // The lengths, alternately light and dark, the first and the last
    // light: the quiet zone's `side` modules joined to a light run beside
    // it, or a run of their own before a dark one.
    let quiet = (false, side);
    let mut lengths: Vec<usize> = Vec::with_capacity(runs.len() + 2);
    let mut colour = None;
    for (dark, length) in std::iter::once(&quiet).chain(runs).chain([&quiet]) {
        match lengths.last_mut() {
            Some(last) if colour == Some(*dark) => *last += length,
            _ => lengths.push(*length),
        }
        colour = Some(*dark);
    }
    lengths
        .windows(7)
        .step_by(2)
        .map(|window| {
            let (before, unit, after) = (window[0], window[1], window[6]);
            let core = [window[2], window[4], window[5]] == [unit; 3] && window[3] == unit * 3;
            let leading = before >= unit * 4 && after >= unit;
            let trailing = after >= unit * 4 && before >= unit;
            if core {
                FINDER_LIKE * (usize::from(leading) + usize::from(trailing))
            } else {
                0
            }
        })
        .sum()
}

/// Rule 2: each block of two by two modules of one colour, blocks
/// overlapping.
fn blocks(matrix: &Matrix) -> usize {
    let side = matrix.side();
    let mut count = 0;
    for row in 1..side {
        for column in 1..side {
            let colour = matrix.is_dark(row, column);
            let same = [(row - 1, column - 1), (row - 1, column), (row, column - 1)]
                .iter()
                .all(|(row, column)| matrix.is_dark(*row, *column) == colour);
            count += usize::from(same);
        }
    }
    count * BLOCK
}

/// Rule 4: ten for each whole five per cent by which the share of dark
/// modules lies beyond 45 to 55 per cent.
fn balance(matrix: &Matrix) -> usize {
    let side = matrix.side();
    let total = side * side;
    if total == 0 {
        return 0;
    }
    let dark: usize = (0..side)
        .map(|row| {
            (0..side)
                .filter(|column| matrix.is_dark(row, *column))
                .count()
        })
        .sum();
    // The least k with 45 - 5k <= 100 * dark / total <= 55 + 5k.
    let deviation = (dark * 20).abs_diff(total * 10);
    deviation.div_ceil(total).saturating_sub(1) * BALANCE
}

#[cfg(test)]
mod tests {
    use super::{balance, blocks, finder_like, line, penalty, same_colour};
    use crate::matrix::Matrix;

    /// The matrix drawn as rows of `#` dark and `.` light.
    fn drawn(rows: &[&str]) -> Matrix {
        let modules = rows
            .iter()
            .flat_map(|row| row.bytes().map(|module| module == b'#'))
            .collect();
        Matrix::new(rows.len(), modules)
    }

    /// The runs of a line drawn as `#` dark and `.` light.
    fn runs(text: &str) -> Vec<(bool, usize)> {
        let modules = text.as_bytes();
        line(modules.len(), |place| modules[place] == b'#')
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_of_five_scores_three_and_each_module_more_one() {
        assert_eq!(same_colour(&runs("####.#.#")), 0, "four are no run");
        assert_eq!(same_colour(&runs("#####.#.")), 3);
        assert_eq!(same_colour(&runs("######.#")), 4);
        assert_eq!(same_colour(&runs("#.......")), 5, "light runs count alike");
        assert_eq!(same_colour(&runs("#####.....#")), 6, "each run on its own");
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn a_finder_like_pattern_scores_forty_for_each_side_with_four_light() {
        // 1:1:3:1:1 with one light module either side: none.
        assert_eq!(finder_like(&runs("#.#.###.#.#....#"), 100), 0);
        // With four light after it: once; with three: none.
        assert_eq!(finder_like(&runs(".#.###.#....#"), 0), 40);
        assert_eq!(finder_like(&runs(".#.###.#...#"), 0), 0);
        // Four light on both sides: twice.
        assert_eq!(finder_like(&runs("....#.###.#....#"), 0), 80);
        // The quiet zone is light: a pattern at the line's start leans on
        // it.
        assert_eq!(finder_like(&runs("#.###.#.#"), 4), 40);
        assert_eq!(
            finder_like(&runs("#.###.#.#"), 3),
            0,
            "a border of three is short"
        );
        // Twice the unit scales the pattern and the light it needs.
        assert_eq!(finder_like(&runs("..##..######..##........#"), 0), 40);
        assert_eq!(
            finder_like(&runs("..##..#####..##........#"), 0),
            0,
            "not 1:1:3:1:1"
        );
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn each_block_of_two_by_two_of_one_colour_scores_three() {
        assert_eq!(blocks(&drawn(&["#.", ".#"])), 0);
        assert_eq!(blocks(&drawn(&["##", "##"])), 3);
        assert_eq!(blocks(&drawn(&["..", ".."])), 3, "light blocks count alike");
        // Three by three of one colour holds four blocks, overlapping.
        assert_eq!(blocks(&drawn(&["###", "###", "###"])), 12);
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn the_balance_scores_ten_for_each_five_per_cent_beyond_the_middle() {
        // 100 modules: 45 to 55 dark score nought, 44 and 56 ten, 39 and
        // 61 twenty, none dark ninety.
        let with = |dark: usize| {
            let modules = (0..100).map(|place| place < dark).collect();
            balance(&Matrix::new(10, modules))
        };
        assert_eq!([with(45), with(50), with(55)], [0, 0, 0]);
        assert_eq!([with(44), with(56), with(40), with(60)], [10, 10, 10, 10]);
        assert_eq!([with(39), with(61)], [20, 20]);
        assert_eq!([with(0), with(100)], [90, 90]);
        assert_eq!(balance(&Matrix::new(0, Vec::new())), 0, "no module");
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn the_penalty_is_the_four_rules_summed_over_rows_and_columns() {
        // Five by five all dark: five rows and five columns of a run of
        // five (3 each), sixteen blocks (3 each), all dark (90).
        let dark = drawn(&["#####"; 5]);
        assert_eq!(penalty(&dark), 10 * 3 + 16 * 3 + 90);
        // A finder-like row in a symbol of seven a side, the quiet zone
        // on both sides: its row scores 80; the six light rows and the two
        // light columns are runs of seven (5 each); the 24 light blocks
        // above and below it 3 each; five of 49 dark is ten per cent, 35
        // beyond the middle's 45, seven steps of five (70).
        let rows = [
            ".......", ".......", ".......", "#.###.#", ".......", ".......", ".......",
        ];
        assert_eq!(penalty(&drawn(&rows)), 80 + 8 * 5 + 24 * 3 + 70);
    }
}
