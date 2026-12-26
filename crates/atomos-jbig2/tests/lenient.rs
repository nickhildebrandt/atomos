// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/lenient.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the lenient decode as the only one and the grouping
// by partition are atomos's own.

//! Streams that break T.88 the way real encoders do, decoded as PDF
//! readers decode them: the decode is lenient, there is no strict one.

mod common;

use common::{check_all, check_pages};

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: reference.
/// (Segments out of the standard's order or kind: a refinement of an
/// intermediate page region and of an immediate one, an intermediate
/// region of unknown length, a reference to a missing segment, a
/// necessary extension, reserved region flags and a reserved segment
/// type, a colour region.)
#[test]
fn segments_against_the_standard_decode_to_their_reference() {
    check_all(&[
        ("lenient_intermediate_page_refinement", "truchet"),
        ("lenient_unknown_length_intermediate", "truchet"),
        ("lenient_missing_reference", "honeycomb"),
        ("lenient_refinement_of_immediate_region", "truchet"),
        ("lenient_necessary_extension", "honeycomb"),
        ("lenient_reserved_region_flags", "truchet"),
        ("lenient_reserved_segment_type", "truchet"),
        ("lenient_colour_region", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: reference.
/// (Data cut short or past its end: trailing bytes, a truncated segment,
/// a missing final OOB, arithmetic and Huffman, MMR rows missing.)
#[test]
fn data_cut_short_or_running_on_decodes_to_its_reference() {
    check_all(&[
        ("lenient_trailing_bytes", "honeycomb"),
        ("lenient_truncated_segment", "truchet"),
        ("lenient_missing_final_oob", "honeycomb"),
        ("lenient_missing_final_oob_huffman", "honeycomb"),
        ("lenient_mmr_rows_missing", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: reference.
/// (Values out of their range: a table past HTHIGH, a grey value past
/// the patterns, a symbol ID past the symbols, a region that fails and is
/// left off its page.)
#[test]
fn values_out_of_range_decode_to_their_reference() {
    check_all(&[
        ("lenient_table_past_hthigh", "honeycomb"),
        ("lenient_gray_value_out_of_range", "maze"),
        ("lenient_symbol_out_of_range", "honeycomb"),
        ("lenient_failing_region", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: reference.
/// (Pages that end wrongly: without an end-of-page segment, with the end
/// of the page before, with a page count in the header that is wrong.)
#[test]
fn pages_that_end_wrongly_decode_to_their_references() {
    for stream in [
        "lenient_page_without_end_of_page",
        "lenient_end_of_page_of_previous_page",
        "lenient_page_count_mismatch",
    ] {
        check_pages(stream, &["truchet", "honeycomb", "maze"]);
    }
}
