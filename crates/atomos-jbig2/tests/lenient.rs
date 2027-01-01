// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jbig2`: `hayro-jbig2/tests/lenient.rs`; the lenient decode as
//! the only one and the grouping by partition are atomos's own.
//!
//! Streams that break T.88 the way real encoders do, decoded as PDF
//! readers decode them: the decode is lenient, there is no strict one.

mod common;

use atomos_jbig2::Error;

use common::{
    IMMEDIATE_GENERIC_REGION, IMMEDIATE_REFINEMENT_REGION, INTERMEDIATE_GENERIC_REGION,
    NOMINAL_PIXELS, PAGE_INFORMATION, check_all, check_pages, decode_embedded, decode_file,
    generic_region_data, page_information, region_information, segment, stream, unlimited,
};

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: reference.
/// (Segments out of the standard's order or kind: a refinement of an
/// intermediate page region and of an immediate one, a reference to a
/// missing segment, a necessary extension, reserved region flags and a
/// reserved segment type, a colour region.)
#[test]
fn segments_against_the_standard_decode_to_their_reference() {
    check_all(&[
        ("lenient_intermediate_page_refinement", "truchet"),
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

/// Verifies: REQ-PDF-20. Technique: fault-injection (upstream's lenient
/// stream of an intermediate generic region whose length is left open).
/// Oracle: specification (T.88 section 7.2.7 leaves the length open to
/// an immediate generic region alone, where an end marker says where its
/// data end: any other segment so written is refused at its header, as
/// jbig2dec 0.20 refuses it; archreview-r184 Q2-5).
#[test]
fn an_intermediate_region_of_unknown_length_is_refused() {
    let data = stream("lenient_unknown_length_intermediate");
    assert_eq!(
        decode_file(&data, &unlimited()).map(|pages| pages.len()),
        Err(Error::UnknownLength)
    );
}

/// Verifies: REQ-PDF-20. Technique: fault-injection (a page of 32 by 8
/// pixels drawn by an immediate generic region, and an intermediate generic
/// region whose data the stream ends inside, as archreview-r184 strand Q3's
/// `ic-cut.jbig2` cut one: read after the immediate region and numbered
/// after it, then numbered before it, so that the page decodes the cut
/// region first; and an immediate refinement region read before the cut
/// region, numbered after it and referring to it). Oracle: reference (the
/// page without the intermediate region: the cut region draws nothing; the
/// page keeps every pixel of its other segments, said incomplete, where the
/// whole page was refused before -- as a cut immediate region keeps its
/// page, and as jbig2dec 0.20 draws it; T.88 gives data cut short no
/// reading. The refinement, whose region is not there, refines the page
/// beneath it, as one that refers to no region does, T.88 7.4.7.5).
#[test]
fn a_page_keeps_what_was_decoded_before_an_intermediate_region_cut_short() {
    let information = segment(0, PAGE_INFORMATION, &[], 1, &page_information(32, 8, 0));
    let drawn = generic_region_data((32, 8), 0, 0x00, &NOMINAL_PIXELS, &[0x5A; 24]);
    let kept = generic_region_data((32, 8), 0, 0x00, &NOMINAL_PIXELS, &[0xA5; 24]);
    for (drawn_number, kept_number) in [(1, 2), (2, 1)] {
        let drawn = segment(drawn_number, IMMEDIATE_GENERIC_REGION, &[], 1, &drawn);
        let kept = segment(kept_number, INTERMEDIATE_GENERIC_REGION, &[], 1, &kept);
        let before = [information.as_slice(), &drawn].concat();
        let reference = decode_embedded(&before).expect("the page without the region");
        let cut = [before.as_slice(), &kept[..kept.len() - 12]].concat();
        let page = decode_embedded(&cut).expect("the page beside the cut region");
        assert_eq!(page.bytes(), reference.bytes(), "{kept_number}");
        assert!(
            page.bytes().iter().any(|byte| *byte != 0),
            "the page is drawn"
        );
        assert!(!page.complete());
        let whole = [before.as_slice(), &kept].concat();
        assert!(decode_embedded(&whole).is_ok_and(|page| page.bytes() == reference.bytes()));
    }
    let drawn = segment(1, IMMEDIATE_GENERIC_REGION, &[], 1, &drawn);
    let mut refinement = region_information(32, 8);
    refinement.push(0x01);
    refinement.extend_from_slice(&[0x3C; 24]);
    let refining =
        |referred: &[u8]| segment(3, IMMEDIATE_REFINEMENT_REGION, referred, 1, &refinement);
    let unrefined = decode_embedded(&[information.as_slice(), &drawn].concat())
        .expect("the page without the refinement");
    let reference = decode_embedded(&[information.as_slice(), &drawn, &refining(&[])].concat())
        .expect("the page refined");
    assert_ne!(reference.bytes(), unrefined.bytes(), "the refinement draws");
    let kept = segment(2, INTERMEDIATE_GENERIC_REGION, &[], 1, &kept);
    let cut = [
        information.as_slice(),
        &drawn,
        &refining(&[2]),
        &kept[..kept.len() - 12],
    ]
    .concat();
    let page = decode_embedded(&cut).expect("the page refined beside the cut region");
    assert_eq!(page.bytes(), reference.bytes());
    assert!(!page.complete());
}
