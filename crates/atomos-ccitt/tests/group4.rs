// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tests/g4.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the rows kept of broken data asserted and the names
// are atomos's own.

//! Group 4 data (T.6) under `/EndOfBlock`, `/EncodedByteAlign` and
//! `/EndOfLine`, each against upstream's reference picture, and data cut
//! inside a row.

mod common;

use atomos_ccitt::{Error, Extent};

use common::{bits, check, check_consumed, decoded, parameters, reference, stream};

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/K` below 0, no end of block.)
#[test]
fn group_4_rows_decode() {
    check("g4", "base", |_| {});
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (`/EndOfBlock` true: the end of facsimile block ends the data.)
#[test]
fn group_4_rows_end_at_their_end_of_block() {
    check("g4_eofb", "base", |parameters| {
        parameters.end_of_block = true;
    });
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: reference.
/// (Pad bits after the end of block, and bytes of other data after it:
/// both are left unread, the bytes read ending at the block's 1,086.)
#[test]
fn what_follows_the_end_of_block_is_not_read() {
    check_consumed("g4_eofb_pad_bits", "base", Some(1086), |parameters| {
        parameters.end_of_block = true;
    });
    check_consumed("g4_eofb_trailing_data", "base", Some(1086), |parameters| {
        parameters.end_of_block = true;
    });
}

/// Verifies: REQ-PDF-21. Technique: combinatorial. Oracle: reference.
/// (`/EncodedByteAlign` without and with `/EndOfBlock`.)
#[test]
fn byte_aligned_group_4_rows_decode() {
    check("g4_byte_align", "base", |parameters| {
        parameters.encoded_byte_align = true;
    });
    check("g4_byte_align_eofb", "base", |parameters| {
        parameters.encoded_byte_align = true;
        parameters.end_of_block = true;
    });
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: reference.
/// (End-of-line codes before Group 4 rows, which PDF allows.)
#[test]
fn end_of_lines_before_group_4_rows_are_read_past() {
    check("g4_eol", "base", |parameters| {
        parameters.end_of_line = true;
        parameters.end_of_block = true;
    });
}

/// Verifies: REQ-PDF-21, REQ-PDF-25. Technique: fault-injection.
/// Oracle: invariant. (Upstream's three bytes of a stream cut short,
/// under `/EndOfBlock`: the decode ends without a panic, its rows no more
/// than asked.)
#[test]
fn a_cut_stream_decodes_without_a_panic() {
    let mut parameters = parameters(8, 2);
    parameters.end_of_block = true;
    let (result, rows) = decoded(&stream("malformed_g4_truncated"), &parameters);
    assert!(rows.len() <= 2);
    if let Ok(decoded) = result {
        assert_eq!(decoded.rows, u32::try_from(rows.len()).expect("rows fit"));
    }
}

/// Verifies: REQ-PDF-21. Technique: fault-injection. Oracle: reference.
/// (Data ending inside row 79: the row decoded so far is given, filled
/// white, the image ends there, and the extent says the data were cut;
/// the whole picture's data are not.)
#[test]
fn data_cut_inside_a_row_gives_the_row_filled_white() {
    check("g4_truncated_line", "g4_truncated_line", |_| {});
    for (name, truncated) in [("g4_truncated_line", true), ("g4", false)] {
        let size = reference(if truncated { name } else { "base" });
        let columns = u32::try_from(size[0].len()).expect("a width fits");
        let rows = u32::try_from(size.len()).expect("a height fits");
        let (result, _) = decoded(&stream(name), &parameters(columns, rows));
        assert_eq!(
            result.map(|extent| extent.truncated),
            Ok(truncated),
            "{name}"
        );
    }
}

/// Verifies: REQ-PDF-21. Technique: fault-injection. Oracle:
/// specification. (A pattern that is no mode, T.6 2.2.4, after three
/// pixels of a row: the row so far is given, filled white, and the
/// decode stops with the error, the rows before it kept.)
#[test]
fn a_pattern_that_is_no_code_gives_the_row_so_far_and_stops() {
    // A white row (V0 at the imaginary row's end), then a black run of 3
    // in horizontal mode (white 0, black 3), then `0000001`.
    let data = bits("1 001 00110101 10 0000001 000");
    let (result, rows) = decoded(&data, &parameters(8, 4));
    assert_eq!(result, Err(Error::InvalidCode));
    assert_eq!(
        rows,
        [
            vec![true; 8],
            vec![false, false, false, true, true, true, true, true]
        ]
    );
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// (Data that ends at a row's end with its last byte's padding, `/Rows`
/// absent: the padding is not taken for a row.)
#[test]
fn padding_after_the_last_row_is_no_row() {
    let mut parameters = parameters(8, 0);
    parameters.rows = None;
    let (result, rows) = decoded(&bits("11"), &parameters);
    assert_eq!(
        result,
        Ok(Extent {
            consumed: 1,
            rows: 2,
            truncated: false,
        })
    );
    assert_eq!(rows, [vec![true; 8], vec![true; 8]]);
    // And the base picture's 96 rows, `/Rows` absent.
    let (result, rows) = decoded(&stream("g4_eofb"), &{
        let mut parameters = parameters;
        parameters.columns = 211;
        parameters.end_of_block = true;
        parameters
    });
    assert_eq!(
        result,
        Ok(Extent {
            consumed: 1086,
            rows: 96,
            truncated: false,
        })
    );
    assert_eq!(rows, reference("base"));
}
