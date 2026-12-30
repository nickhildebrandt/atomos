// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tests/codes.rs`, `tests/edges.rs`, `tests/modes.rs`
// and `tests/dimensions.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the budget, the columns at a word's edge, the codes past the tables and
// the names are atomos's own.

//! The codes of T.4 and T.6 under each coding: every run length of both
//! colours, the changes at a row's edges, each mode of the
//! two-dimensional coding, and pictures one pixel wide or high, each
//! against upstream's reference picture; the columns at a word's edge
//! against rows written from T.4's tables; patterns that are no code.

mod common;

use atomos_budget::{Budget, Exhausted, Limits, Resource, Stop};
use atomos_ccitt::{Coding, Error, Extent, decode};

use common::{Bitmap, Collector, bits, check, decoded, parameters, pixels};

/// Verifies: REQ-PDF-21. Technique: exhaustive. Oracle: reference.
/// (Every run length of both colours, 0 to 2560 and the make-up codes
/// past it, in one dimension; upstream's wedge picture.)
#[test]
fn every_run_length_decodes_in_one_dimension() {
    check("codes_g3_1d", "wedge", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: exhaustive. Oracle: reference.
/// (Every run length in Group 3's two-dimensional coding.)
#[test]
fn every_run_length_decodes_in_group_3_two_dimensional_coding() {
    check("codes_g3_2d", "wedge", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: exhaustive. Oracle: reference.
/// (Every run length in Group 4.)
#[test]
fn every_run_length_decodes_in_group_4() {
    check("codes_g4", "wedge", |_| {});
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (Changes at a row's first and last pixel, Group 4.)
#[test]
fn changes_at_the_row_edges_decode_in_group_4() {
    check("edges_g4", "edges", |_| {});
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (Changes at a row's first and last pixel, one dimension.)
#[test]
fn changes_at_the_row_edges_decode_in_one_dimension() {
    check("edges_g3_1d", "edges", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (Changes at a row's first and last pixel, Group 3 two-dimensional.)
#[test]
fn changes_at_the_row_edges_decode_in_group_3_two_dimensional_coding() {
    check("edges_g3_2d", "edges", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (Pass mode, T.4 4.2.1.3.2 a), in Group 4 and Group 3.)
#[test]
fn pass_mode_decodes_in_group_4_and_group_3() {
    check("mode_pass_g4", "mode_pass", |_| {});
    check("mode_pass_g3_2d", "mode_pass", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (Vertical mode, each offset from 3 left to 3 right.)
#[test]
fn vertical_mode_decodes_in_group_4_and_group_3() {
    check("mode_vertical_g4", "mode_vertical", |_| {});
    check("mode_vertical_g3_2d", "mode_vertical", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (Horizontal mode.)
#[test]
fn horizontal_mode_decodes_in_group_4_and_group_3() {
    check("mode_horizontal_g4", "mode_horizontal", |_| {});
    check("mode_horizontal_g3_2d", "mode_horizontal", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (`/Columns` 1, under each coding.)
#[test]
fn a_picture_one_pixel_wide_decodes_under_each_coding() {
    check("width_1_g4", "width_1", |_| {});
    check("width_1_g3_1d", "width_1", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
    });
    check("width_1_g3_2d", "width_1", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
    });
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (`/Rows` 1, under each coding.)
#[test]
fn a_picture_one_pixel_high_decodes_under_each_coding() {
    check("height_1_g4", "height_1", |_| {});
    check("height_1_g3_1d", "height_1", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
    });
    check("height_1_g3_2d", "height_1", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
    });
}

/// Verifies: REQ-PDF-21, REQ-PDF-17. Technique: boundary. Oracle:
/// specification. (`/Columns` at its largest, 2^32 - 1: the change lists
/// are asked of the budget before they are made, and a budget of a
/// gibibyte refuses them; upstream's test only asked that it ends.)
#[test]
fn the_largest_column_count_is_refused_by_the_budget_before_it_is_allocated() {
    let budget = Budget::new(Limits {
        bytes: 1 << 30,
        work: u64::MAX,
    });
    let mut collector = Collector::new(u32::MAX);
    let result = decode(
        &[0x80, 0x00],
        &parameters(u32::MAX, 1),
        &mut collector,
        &budget,
    );
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: u64::from(u32::MAX) * 8,
            available: 1 << 30,
        })))
    );
    assert_eq!(collector.rows, Bitmap::new());
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// The rows of a picture `columns` wide at a 32-bit word's edge, coded in
/// one dimension from T.4's tables 2 and 3: all white; all black; white
/// to the last pixel, which is black; one white, black, one white.
fn word_edge_rows(columns: u32) -> (String, Vec<Vec<u32>>) {
    // T.4 table 2's codes of the runs these rows use.
    let white = |run: u32| match run {
        0 => "00110101",
        1 => "000111",
        30 => "00000011",
        31 => "00011010",
        32 => "00011011",
        33 => "00010010",
        _ => unreachable!("only these white runs are written"),
    };
    let black = |run: u32| match run {
        1 => "010",
        29 => "000011001101",
        30 => "000001101000",
        31 => "000001101001",
        32 => "000001101010",
        33 => "000001101011",
        _ => unreachable!("only these black runs are written"),
    };
    let written = [
        white(columns).to_owned(),
        [white(0), black(columns)].concat(),
        [white(columns - 1), black(1)].concat(),
        [white(1), black(columns - 2), white(1)].concat(),
    ]
    .concat();
    let changes = vec![vec![], vec![0], vec![columns - 1], vec![1, columns - 1]];
    (written, changes)
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// (`/Columns` 31, 32 and 33: a 32-bit word's edge, and runs to the
/// row's last pixel; the rows written from T.4's tables.)
#[test]
fn columns_at_a_word_edge_decode_to_the_rows_written() {
    for columns in [31, 32, 33] {
        let (written, changes) = word_edge_rows(columns);
        let mut parameters = parameters(columns, 4);
        parameters.coding = Coding::Group3OneDimensional;
        let data = bits(&written);
        let (result, rows) = decoded(&data, &parameters);
        assert_eq!(
            result,
            Ok(Extent {
                consumed: data.len(),
                rows: 4,
                truncated: false,
            }),
            "{columns}"
        );
        let expected: Vec<Vec<bool>> = changes.iter().map(|row| pixels(row, columns)).collect();
        assert_eq!(rows, expected, "{columns}");
    }
}

/// Verifies: REQ-PDF-21. Technique: syntax. Oracle: specification.
/// (Mutated codes: eight zeros where a white run's code begins, and an
/// extension code, T.4 table 4's `0000001xxx`, where a mode's begins:
/// neither is a code there.)
#[test]
fn patterns_that_are_no_code_are_refused() {
    let mut one_dimensional = parameters(8, 1);
    one_dimensional.coding = Coding::Group3OneDimensional;
    let (result, rows) = decoded(&bits("00000000 1"), &one_dimensional);
    assert_eq!(result, Err(Error::InvalidCode));
    assert_eq!(rows, Bitmap::new());
    let (result, rows) = decoded(&bits("0000001 111 1111"), &parameters(8, 1));
    assert_eq!(result, Err(Error::InvalidCode));
    assert_eq!(rows, Bitmap::new());
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// (Make-up codes summing past 2^32 - 1 pixels: 1,677,722 codes of
/// 2560, T.4 table 3's `000000011111`, then a terminating code.)
#[test]
fn a_run_past_the_largest_count_is_refused() {
    let mut one_dimensional = parameters(8, 1);
    one_dimensional.coding = Coding::Group3OneDimensional;
    let written = "000000011111".repeat(1_677_722) + "00110101";
    let (result, rows) = decoded(&bits(&written), &one_dimensional);
    assert_eq!(result, Err(Error::InvalidCode));
    assert_eq!(rows, Bitmap::new());
}
