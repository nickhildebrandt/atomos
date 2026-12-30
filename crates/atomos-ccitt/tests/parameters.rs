// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tests/settings.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the empty partitions and the names are atomos's own.

//! `/Rows` and `/EndOfBlock` of ISO 32000-2 table 11 against what the
//! data holds: fewer rows asked than coded, more, none stated; an end of
//! block expected and absent; and `/Columns` or `/Rows` of 0.

mod common;

use atomos_ccitt::{Coding, Extent};

use common::{Bitmap, check, check_consumed, decoded, parameters};

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (`/Rows` 48 of the 96 coded: the decode stops after row 48, at its
/// byte 127.)
#[test]
fn fewer_rows_asked_than_coded_stop_the_decode_there() {
    check_consumed("g4", "base", Some(127), |parameters| {
        parameters.rows = Some(48);
    });
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (`/Rows` 200 of the 96 coded: the end of block ends the decode first.)
#[test]
fn an_end_of_block_before_the_rows_asked_ends_the_decode() {
    check("g4_eofb", "base", |parameters| {
        parameters.end_of_block = true;
        parameters.rows = Some(200);
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/Rows` absent: the return to control ends the decode, in one and in
/// two dimensions.)
#[test]
fn without_rows_the_return_to_control_ends_the_decode() {
    check("g3_1d_rtc", "base", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
        parameters.end_of_line = true;
        parameters.end_of_block = true;
        parameters.rows = None;
    });
    check("g3_2d_rtc", "base", |parameters| {
        parameters.coding = Coding::Group3TwoDimensional;
        parameters.end_of_line = true;
        parameters.end_of_block = true;
        parameters.rows = None;
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/EndOfBlock` true, the data without its end of block: the rows and
/// the data's end end the decode, in Group 4 and Group 3.)
#[test]
fn an_end_of_block_expected_and_absent_is_no_error() {
    check("g4", "base", |parameters| parameters.end_of_block = true);
    check("g3_1d_eol", "base", |parameters| {
        parameters.coding = Coding::Group3OneDimensional;
        parameters.end_of_line = true;
        parameters.end_of_block = true;
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/EndOfBlock` false with an end of block in the data, `/Rows` given:
/// its two codes are read past as the end-of-line codes PDF allows, and
/// every byte is read.)
#[test]
fn an_end_of_block_not_expected_is_read_past_as_end_of_lines() {
    check_consumed("g4_eofb", "base", Some(1086), |_| {});
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// (`/Columns` 0 and `/Rows` 0, below the table's range: nothing is
/// decoded and nothing read, under each coding.)
#[test]
fn no_columns_or_no_rows_decode_to_nothing() {
    for coding in [
        Coding::Group4,
        Coding::Group3OneDimensional,
        Coding::Group3TwoDimensional,
    ] {
        let mut no_columns = parameters(0, 4);
        no_columns.coding = coding;
        let mut no_rows = parameters(8, 0);
        no_rows.coding = coding;
        for parameters in [no_columns, no_rows] {
            let (result, rows) = decoded(&[0xFF; 4], &parameters);
            assert_eq!(
                result,
                Ok(Extent {
                    consumed: 0,
                    rows: 0,
                    truncated: false,
                })
            );
            assert_eq!(rows, Bitmap::new());
        }
    }
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// (No data, and data of nothing but zeros, `/Rows` absent: no row, whose
/// codes each hold a one, is in it, under each coding.)
#[test]
fn data_of_nothing_but_zeros_holds_no_row() {
    for coding in [
        Coding::Group4,
        Coding::Group3OneDimensional,
        Coding::Group3TwoDimensional,
    ] {
        let mut parameters = parameters(8, 0);
        parameters.rows = None;
        parameters.coding = coding;
        for data in [&[][..], &[0; 4][..]] {
            let (result, rows) = decoded(data, &parameters);
            assert_eq!(
                result,
                Ok(Extent {
                    consumed: 0,
                    rows: 0,
                    truncated: false,
                }),
                "{coding:?}"
            );
            assert_eq!(rows, Bitmap::new());
        }
    }
}
