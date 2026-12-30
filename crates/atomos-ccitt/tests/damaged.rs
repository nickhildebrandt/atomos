// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tests/recovery.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); `/DamagedRowsBeforeError` and the replaced rows of ISO
// 32000-2 table 11, the rows written by hand and the names are atomos's
// own.

//! Damaged rows: a Group 3 row that does not decode, where end-of-line
//! codes find its end, is replaced as ISO 32000-2 table 11 says -- by the
//! previous row if that was not damaged, else by a white row -- and
//! `/DamagedRowsBeforeError` bounds how many may follow one another.
//! Without end-of-line codes, or in Group 4, a row that does not decode
//! stops the decode. Upstream's damaged streams are held to the base
//! picture with the damaged row replaced; the boundaries to rows written
//! from T.4's tables.

mod common;

use atomos_ccitt::{Coding, Error, Extent, Parameters};

use common::{Bitmap, END_OF_LINE, bits, check, decoded, parameters, reference, stream};

/// The rows of 8 pixels written by hand: white, black, damaged.
const WHITE: &str = "10011";
const BLACK: &str = "00110101 000101";
/// Eight zeros where a white run's code begins: no code (T.4 table 2).
const DAMAGED: &str = "00000000 1";

/// Group 3 data of `rows`, each after an end of line.
fn with_end_of_lines(rows: &[&str]) -> Vec<u8> {
    bits(
        &rows
            .iter()
            .flat_map(|row| [END_OF_LINE, row])
            .collect::<String>(),
    )
}

/// One-dimensional parameters for `rows` rows of 8 pixels with end-of-line
/// codes, tolerating `tolerated` damaged rows.
fn tolerating(rows: u32, tolerated: u32) -> Parameters {
    let mut parameters = parameters(8, rows);
    parameters.coding = Coding::Group3OneDimensional;
    parameters.end_of_line = true;
    parameters.damaged_rows_before_error = tolerated;
    parameters
}

/// A white row, or a black one.
fn row(white: bool) -> Vec<bool> {
    vec![white; 8]
}

/// The base picture with row `damaged` replaced by the row before it.
fn base_with_row_replaced(damaged: usize) -> Bitmap {
    let mut base = reference("base");
    let previous = base[damaged - 1].clone();
    base[damaged] = previous;
    base
}

/// `stream` decoded as the base picture's one-dimensional rows with
/// end-of-line codes, tolerating `tolerated` damaged rows.
fn base_decoded(
    stream_name: &str,
    coding: Coding,
    tolerated: u32,
) -> (Result<Extent, Error>, Bitmap) {
    let mut parameters = parameters(211, 96);
    parameters.coding = coding;
    parameters.end_of_line = true;
    parameters.damaged_rows_before_error = tolerated;
    decoded(&stream(stream_name), &parameters)
}

/// Verifies: REQ-PDF-21. Technique: fault-injection. Oracle: reference.
/// (Upstream's stream whose row 40 has a byte changed: its bits read as
/// the make-up code of 2368, T.4 table 3, a run past the row's end that is
/// cut at it, and the bits after it are skipped to the next end of line.
/// No code is broken, so no row is damaged and none need be tolerated:
/// upstream's reference picture, row 40 white.)
#[test]
fn a_corrupt_row_read_as_a_run_past_its_end_is_white() {
    check("g3_1d_corrupt_line", "g3_1d_corrupt_line", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
        parameters.end_of_line = true;
    });
}

/// Verifies: REQ-PDF-21. Technique: fault-injection. Oracle: reference.
/// (Row 40 cut short before its end of line, in one dimension.)
#[test]
fn a_row_cut_short_is_replaced_by_the_row_before_it() {
    let (result, rows) = base_decoded("g3_1d_truncated_line", Coding::Group3OneDimensional, 1);
    assert_eq!(
        result,
        Ok(Extent {
            consumed: 1575,
            rows: 96,
            truncated: false,
        })
    );
    assert_eq!(rows, base_with_row_replaced(40));
}

/// Verifies: REQ-PDF-21. Technique: fault-injection. Oracle: reference.
/// (Row 40 cut short in two-dimensional data: replaced by row 39, and
/// every row from 42 on the base picture's again. Row 41 is coded against the true row 40 and decoded against its
/// replacement, as a fax receiver does; no reference holds that row, so it
/// is held only to its width.)
#[test]
fn a_two_dimensional_row_cut_short_is_replaced_by_the_row_before_it() {
    let (result, rows) = base_decoded("g3_2d_truncated_line", Coding::Group3TwoDimensional, 1);
    assert_eq!(
        result,
        Ok(Extent {
            consumed: 1390,
            rows: 96,
            truncated: false,
        })
    );
    let expected = base_with_row_replaced(40);
    let differing: Vec<usize> = (0..96).filter(|&y| rows[y] != expected[y]).collect();
    assert_eq!(differing, [41]);
    assert_eq!(rows[41].len(), 211);
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (`/DamagedRowsBeforeError` 0, the default: the first damaged row stops
/// the decode, and the 40 rows before it stand.)
#[test]
fn with_none_tolerated_the_first_damaged_row_stops_the_decode() {
    for (name, coding) in [
        ("g3_1d_truncated_line", Coding::Group3OneDimensional),
        ("g3_2d_truncated_line", Coding::Group3TwoDimensional),
    ] {
        let (result, rows) = base_decoded(name, coding, 0);
        assert_eq!(result, Err(Error::DamagedRows), "{name}");
        assert_eq!(rows, reference("base")[..40], "{name}");
    }
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// (Two damaged rows after a black row: tolerating 2, the first is the
/// black row before it and the second white, as table 11 says, and the
/// rows after decode; tolerating 1, the second stops the decode; 0, the
/// first.)
#[test]
fn damaged_rows_one_after_another_are_tolerated_up_to_the_limit() {
    let data = with_end_of_lines(&[WHITE, BLACK, DAMAGED, DAMAGED, BLACK]);
    let (result, rows) = decoded(&data, &tolerating(5, 2));
    assert_eq!(
        result,
        Ok(Extent {
            consumed: data.len(),
            rows: 5,
            truncated: false,
        })
    );
    assert_eq!(
        rows,
        [row(true), row(false), row(false), row(true), row(false)]
    );
    let (result, rows) = decoded(&data, &tolerating(5, 1));
    assert_eq!(result, Err(Error::DamagedRows));
    assert_eq!(rows, [row(true), row(false), row(false)]);
    let (result, rows) = decoded(&data, &tolerating(5, 0));
    assert_eq!(result, Err(Error::DamagedRows));
    assert_eq!(rows, [row(true), row(false)]);
}

/// Verifies: REQ-PDF-21. Technique: state-transition. Oracle:
/// specification. (Damaged, whole, damaged, whole: a whole row ends the
/// count, so one tolerated suffices, and each damaged row follows an
/// undamaged one and is replaced by it.)
#[test]
fn a_whole_row_between_damaged_rows_ends_their_count() {
    let data = with_end_of_lines(&[BLACK, DAMAGED, WHITE, DAMAGED, BLACK]);
    let (result, rows) = decoded(&data, &tolerating(5, 1));
    assert_eq!(result.map(|decoded| decoded.rows), Ok(5));
    assert_eq!(
        rows,
        [row(false), row(false), row(true), row(true), row(false)]
    );
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// (The first row damaged: its previous row is T.4's imaginary white
/// one.)
#[test]
fn a_damaged_first_row_is_white() {
    let data = with_end_of_lines(&[DAMAGED, BLACK]);
    let (result, rows) = decoded(&data, &tolerating(2, 1));
    assert_eq!(result.map(|decoded| decoded.rows), Ok(2));
    assert_eq!(rows, [row(true), row(false)]);
}

/// Verifies: REQ-PDF-21. Technique: decision-table. Oracle:
/// specification. (Table 11: damaged rows are found by end-of-line codes
/// and `/K` 0 or more; without end-of-line codes, and in Group 4, the
/// first row that does not decode stops the decode with its own error,
/// however many damaged rows are tolerated.)
#[test]
fn without_end_of_lines_or_in_group_4_a_broken_row_stops_the_decode() {
    let data = bits(&[BLACK, DAMAGED, BLACK].concat());
    let mut parameters = tolerating(3, 5);
    parameters.end_of_line = false;
    let (result, rows) = decoded(&data, &parameters);
    assert_eq!(result, Err(Error::InvalidCode));
    assert_eq!(rows, [row(false)]);

    parameters.coding = Coding::Group4;
    let (result, rows) = decoded(&bits("1 0000001 1"), &parameters);
    assert_eq!(result, Err(Error::InvalidCode));
    assert_eq!(rows, [row(true)]);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: specification.
/// (A two-dimensional row with a pattern that is no mode, tolerated:
/// replaced by the row before it, the next row coded against the
/// replacement.)
#[test]
fn a_damaged_two_dimensional_row_is_replaced() {
    // Tag 1 and a black row; tag 0 and no mode; tag 0 and V0 twice
    // (black from b1 = 0, white at the row's end): black again.
    let data = with_end_of_lines(&["1 00110101 000101", "0 0000001", "0 1 1"]);
    let mut parameters = tolerating(3, 1);
    parameters.coding = Coding::Group3TwoDimensional;
    let (result, rows) = decoded(&data, &parameters);
    assert_eq!(result.map(|decoded| decoded.rows), Ok(3));
    assert_eq!(rows, [row(false), row(false), row(false)]);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/EndOfLine` true over data with none: no end of line is found
/// before a row, and the rows follow without them.)
#[test]
fn end_of_line_said_but_absent_decodes_without_them() {
    check("g3_1d", "base", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
        parameters.end_of_line = true;
    });
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (A run past the row's end, upstream's two bytes: cut at the row's end.)
#[test]
fn a_run_past_the_row_end_is_cut_at_it() {
    check(
        "g3_1d_run_past_line_end",
        "g3_1d_run_past_line_end",
        |parameters| {
            parameters.coding = Coding::Group3OneDimensional;
        },
    );
}
