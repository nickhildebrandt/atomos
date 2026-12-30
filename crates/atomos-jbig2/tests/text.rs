// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/text.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the grouping by partition and the streams written by
// hand are atomos's own.

//! Text regions (T.88 section 6.4): every reference corner, transposed
//! and not, refinement of the placed symbols, placements at the edges of
//! what the integers allow, and the refusals of the symbols a region
//! draws on.

mod common;

use atomos_jbig2::Error;

use common::{
    INTERMEDIATE_TEXT_REGION, check_all, decode_embedded, embedded, huffman_text_region_data,
    one_pixel_dictionary, segment,
};

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
/// (Section 7.4.3.1.7: a run code that repeats a code length 3 times
/// where one symbol is left is refused.)
#[test]
fn symbol_id_run_codes_past_the_symbols_are_refused() {
    // Run code 33, "no code 3 to 10 times", of a 1-bit code; it with a
    // repeat of 3.
    let mut symbol_ids = [0; 18];
    symbol_ids[16] = 0x01;
    let region = huffman_text_region_data(1, &symbol_ids, &[]);
    let page = embedded(
        8,
        8,
        0,
        &[
            one_pixel_dictionary(1),
            segment(2, INTERMEDIATE_TEXT_REGION, &[1], 1, &region),
        ],
    );
    assert_eq!(decode_embedded(&page).map(drop), Err(Error::HuffmanCode));
}

/// Verifies: REQ-PDF-25. Technique: boundary. Oracle: invariant.
/// (A region draws on 2^20 symbols at most, so its symbol IDs' contexts
/// stay few: one referring 1,025 times, in the long form of section
/// 7.2.4, to a dictionary of 1,024 symbols of no pixel is refused before
/// it is read.)
#[test]
fn a_text_region_drawing_on_more_than_2_to_the_20_symbols_is_refused() {
    // 1,024 symbols of width 0 in one height class: HCDH 1, DW 0 each,
    // OOB, BMSIZE 0, no byte of bitmap; EXRUNLENGTH 0 and 1,024.
    let mut dictionary = vec![0x00, 0x01, 0, 0, 0x04, 0x00, 0, 0, 0x04, 0x00];
    dictionary.extend_from_slice(&[0; 128]);
    dictionary.extend_from_slice(&[0x7E, 0x00, 0x06, 0x02, 0xF0]);

    let count: u32 = 1025;
    let mut region = 2_u32.to_be_bytes().to_vec();
    region.push(INTERMEDIATE_TEXT_REGION);
    region.extend_from_slice(&(0xE000_0000 | count).to_be_bytes());
    region.extend(std::iter::repeat_n(0, 129));
    region.extend(std::iter::repeat_n(1, 1025));
    region.push(1);
    let data = huffman_text_region_data(1, &common::ONE_SYMBOL_IDS, &[0, 0]);
    region.extend_from_slice(&u32::try_from(data.len()).expect("a length").to_be_bytes());
    region.extend_from_slice(&data);

    let page = embedded(
        8,
        8,
        0,
        &[
            segment(1, common::SYMBOL_DICTIONARY, &[], 1, &dictionary),
            region,
        ],
    );
    assert_eq!(decode_embedded(&page).map(drop), Err(Error::TooManySymbols));
}

/// Verifies: REQ-PDF-20. Technique: combinatorial. Oracle: reference.
/// (REFCORNER and TRANSPOSED: every corner, transposed and not; the top
/// left corner untransposed is the other tests' default.)
#[test]
fn every_reference_corner_decodes_to_its_reference() {
    check_all(&[
        ("text_bottomleft", "sphere"),
        ("text_bottomright", "sphere"),
        ("text_topright", "sphere"),
        ("text_bottomleft_transposed", "sphere"),
        ("text_bottomright_transposed", "sphere"),
        ("text_topright_transposed", "sphere"),
        ("text_topleft_transposed", "sphere"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (Refined instances, section 6.4.11: template 0 and 1, custom adaptive
/// pixels, a negative width delta, positive and large offsets, a
/// reference far away.)
#[test]
fn every_refined_instance_decodes_to_its_reference() {
    check_all(&[
        ("text_refine", "honeycomb"),
        ("text_refine_template1", "honeycomb"),
        ("text_refine_custom_at", "honeycomb"),
        ("text_refine_negative_delta_width", "honeycomb"),
        ("text_refine_positive_offset", "honeycomb"),
        ("text_refine_large_offsets", "honeycomb"),
        ("text_refine_far_reference", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (A negative SBDSOFFSET, many instances, an instance far to the left,
/// a large integer, and regions composed on one page.)
#[test]
fn placements_at_the_integers_edges_decode_to_their_reference() {
    check_all(&[
        ("text_negative_ds_offset", "honeycomb"),
        ("text_many_instances", "honeycomb"),
        ("text_instance_far_left", "honeycomb"),
        ("text_large_integer", "honeycomb"),
        ("text_composition", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: scenario. Oracle: reference.
/// (A text region refined afterwards, also with the page's default pixel
/// black.)
#[test]
fn a_text_region_then_refined_decodes_to_its_reference() {
    check_all(&[
        ("text_then_refine", "honeycomb"),
        ("text_then_refine_default_pixel", "honeycomb"),
    ]);
}
