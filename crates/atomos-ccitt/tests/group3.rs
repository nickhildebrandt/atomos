// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tests/g3_1d.rs` and `tests/g3_2d.rs` at upstream
// commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the names are atomos's own.

//! Group 3 data (T.4) under the parameters of ISO 32000-2 table 11 that
//! shape it -- `/K` 0 and above, `/EndOfLine`, `/EncodedByteAlign`,
//! `/EndOfBlock` -- with fill before the end-of-line codes and the
//! return to control, each against upstream's reference picture.

mod common;

use atomos_ccitt::Coding;

use common::{check, decoded, parameters, reference, stream};

/// The base picture's stream `name` decoded in one dimension with the
/// parameters `end_of_line`, `encoded_byte_align` and `end_of_block`.
fn one_dimensional(name: &str, end_of_line: bool, encoded_byte_align: bool, end_of_block: bool) {
    check(name, "base", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
        parameters.end_of_line = end_of_line;
        parameters.encoded_byte_align = encoded_byte_align;
        parameters.end_of_block = end_of_block;
    });
}

/// The base picture's stream `name` decoded in Group 3's two-dimensional
/// coding with the parameters `end_of_line`, `encoded_byte_align` and
/// `end_of_block`.
fn two_dimensional(name: &str, end_of_line: bool, encoded_byte_align: bool, end_of_block: bool) {
    check(name, "base", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
        parameters.end_of_line = end_of_line;
        parameters.encoded_byte_align = encoded_byte_align;
        parameters.end_of_block = end_of_block;
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/K` 0, no end-of-line codes, no alignment.)
#[test]
fn one_dimensional_rows_decode_without_end_of_lines() {
    one_dimensional("g3_1d", false, false, false);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/EndOfLine` true: an end of line before each row.)
#[test]
fn one_dimensional_rows_decode_with_end_of_lines() {
    one_dimensional("g3_1d_eol", true, false, false);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (Fill zeros before each end of line, T.4 4.1.3.)
#[test]
fn fill_before_each_end_of_line_is_read_past() {
    one_dimensional("g3_1d_eol_fill", true, false, false);
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (Long fills, far past a byte.)
#[test]
fn long_fill_before_each_end_of_line_is_read_past() {
    one_dimensional("g3_1d_long_fill", true, false, false);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/EndOfBlock` true: the return to control ends the data.)
#[test]
fn one_dimensional_rows_end_at_their_return_to_control() {
    one_dimensional("g3_1d_rtc", true, false, true);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/EncodedByteAlign` true without end-of-line codes.)
#[test]
fn byte_aligned_one_dimensional_rows_decode() {
    one_dimensional("g3_1d_byte_align", false, true, false);
}

/// Verifies: REQ-PDF-21. Technique: combinatorial. Oracle: reference.
/// (`/EncodedByteAlign` with `/EndOfLine`: each end of line ends at a
/// byte's end.)
#[test]
fn byte_aligned_one_dimensional_rows_decode_with_end_of_lines() {
    one_dimensional("g3_1d_byte_align_eol", true, true, false);
    one_dimensional("g3_1d_byte_align_eol_fill", true, true, false);
}

/// Verifies: REQ-PDF-21. Technique: combinatorial. Oracle: reference.
/// (`/EncodedByteAlign`, `/EndOfLine` and `/EndOfBlock` together.)
#[test]
fn byte_aligned_one_dimensional_rows_end_at_their_return_to_control() {
    one_dimensional("g3_1d_byte_align_rtc", true, true, true);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/K` above 0, no end-of-line codes.)
#[test]
fn two_dimensional_rows_decode_without_end_of_lines() {
    two_dimensional("g3_2d", false, false, false);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/K` above 0 with end-of-line codes, with and without fill.)
#[test]
fn two_dimensional_rows_decode_with_end_of_lines() {
    two_dimensional("g3_2d_eol", true, false, false);
    two_dimensional("g3_2d_eol_fill", true, false, false);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (The two-dimensional return to control: six end-of-line codes each
/// with its tag bit, T.4 4.2.4.)
#[test]
fn two_dimensional_rows_end_at_their_return_to_control() {
    two_dimensional("g3_2d_rtc", true, false, true);
}

/// Verifies: REQ-PDF-21. Technique: combinatorial. Oracle: reference.
/// (`/EncodedByteAlign` without and with `/EndOfLine`, and with fill.)
#[test]
fn byte_aligned_two_dimensional_rows_decode() {
    two_dimensional("g3_2d_byte_align", false, true, false);
    two_dimensional("g3_2d_byte_align_eol", true, true, false);
    two_dimensional("g3_2d_byte_align_eol_fill", true, true, false);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (Every row's tag bit 1: all rows in one dimension.)
#[test]
fn two_dimensional_data_of_one_dimensional_rows_decodes() {
    two_dimensional("g3_2d_all_1d", false, false, false);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (One-dimensional rows at irregular intervals, not every `/K`th.)
#[test]
fn irregular_tag_bits_decode() {
    two_dimensional("g3_2d_irregular_tags", false, false, false);
}

/// Verifies: REQ-PDF-21, REQ-PDF-25. Technique: fault-injection. Oracle:
/// the whole stream's decode. (Data with end-of-line codes cut halfway:
/// the data's end is no damaged row to step over -- the rows before the
/// cut equal the whole decode's, the row it falls in is left out, the
/// decode ends there and the extent says the data were cut; whole, they
/// are not.)
#[test]
fn data_with_end_of_lines_cut_inside_a_row_end_there() {
    let base = reference("base");
    let columns = u32::try_from(base[0].len()).expect("a width fits");
    let rows = u32::try_from(base.len()).expect("a height fits");
    let mut parameters = parameters(columns, rows);
    parameters.coding = Coding::Group3OneDimensional;
    parameters.end_of_line = true;
    let data = stream("g3_1d_eol");
    let (whole, whole_rows) = decoded(&data, &parameters);
    assert_eq!(whole.map(|extent| extent.truncated), Ok(false));
    let (cut, cut_rows) = decoded(&data[..data.len() / 2], &parameters);
    let extent = cut.expect("the rows before the cut");
    assert!(extent.truncated);
    let standing = cut_rows.len();
    assert!(
        standing > 0 && standing < whole_rows.len(),
        "{standing} rows"
    );
    assert_eq!(cut_rows[..], whole_rows[..standing]);
}
