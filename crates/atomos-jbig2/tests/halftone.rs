// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/halftone.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the grouping by partition and the streams written by
// hand are atomos's own.

//! Pattern dictionaries and halftone regions (T.88 sections 6.6 and
//! 6.7): the grey-scale image's templates and bit planes, MMR, skipped
//! cells, rotated grids, the operators that place each pattern, patterns
//! of many sizes, and a grid too large.

mod common;

use atomos_jbig2::Error;

use common::{
    INTERMEDIATE_HALFTONE_REGION, PATTERN_DICTIONARY, check, check_all, check_picture, crop,
    decode_embedded, embedded, reference, region_information, segment,
};

/// Verifies: REQ-PDF-25. Technique: boundary. Oracle: invariant.
/// (A grid of 2^22 + 1 cells a row, wider than any bitmap, section
/// 7.4.5.1.2, over a dictionary of one blank pattern, coded whole: it is refused
/// before anything of it is allocated.)
#[test]
fn a_grid_wider_than_any_bitmap_is_refused() {
    // MMR, patterns of 1 by 1 pixel, GRAYMAX 0, the collective bitmap's
    // one white row coded V0.
    let dictionary = segment(
        1,
        PATTERN_DICTIONARY,
        &[],
        1,
        &[0x01, 1, 1, 0, 0, 0, 0, 0x80],
    );
    let mut region = region_information(8, 8);
    region.push(0x00);
    region.extend_from_slice(&((1_u32 << 22) + 1).to_be_bytes());
    region.extend_from_slice(&1_u32.to_be_bytes());
    region.extend_from_slice(&[0; 8]);
    region.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]);
    let page = embedded(
        8,
        8,
        0,
        &[
            dictionary,
            segment(2, INTERMEDIATE_HALFTONE_REGION, &[1], 1, &region),
        ],
    );
    assert_eq!(decode_embedded(&page).map(drop), Err(Error::GridTooLarge));
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (A halftone region with its dictionary on the page and in the globals,
/// one whose patterns are placed by REPLACE at whole words, and the
/// grey-scale image in each template.)
#[test]
fn every_grey_scale_template_decodes_to_its_reference() {
    check_all(&[
        ("halftone", "maze"),
        ("halftone_replace_word_aligned", "maze"),
        ("halftone_global", "maze"),
        ("halftone_template1", "maze"),
        ("halftone_template2", "maze"),
        ("halftone_template3", "maze"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (Ten bit planes of Gray code, arithmetic and MMR coded.)
#[test]
fn ten_bit_planes_decode_to_their_reference() {
    check_all(&[
        ("halftone_10_bitplanes", "maze"),
        ("halftone_10_bitplanes_mmr", "maze"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (MMR bit planes, each ending where the next starts, section C.5.)
#[test]
fn mmr_bit_planes_end_where_the_next_starts() {
    check_picture(
        "halftone_mmr_bitplane_boundary",
        &crop(&reference("maze"), (63, 0, 27, 9)),
    );
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (HENABLESKIP: cells past the region skipped, on a straight grid and a
/// rotated one in every template.)
#[test]
fn skipped_cells_decode_to_their_reference() {
    check("halftone_skip_unused", "maze");
    check_all(&[
        ("halftone_rotated_grid", "sphere"),
        ("halftone_rotated_grid_skip", "sphere"),
        ("halftone_rotated_grid_skip_template1", "sphere"),
        ("halftone_rotated_grid_skip_template2", "sphere"),
        ("halftone_rotated_grid_skip_template3", "sphere"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: scenario. Oracle: reference.
/// (A halftone region refined afterwards, also with the page's default
/// pixel black.)
#[test]
fn a_halftone_region_then_refined_decodes_to_its_reference() {
    check_all(&[
        ("halftone_then_refine", "maze"),
        ("halftone_then_refine_default_pixel", "maze"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (HCOMBOP: patterns placed with each operator, section 6.6.5.2.)
#[test]
fn every_pattern_operator_decodes_to_its_reference() {
    check_all(&[
        ("halftone_combination_operators", "truchet"),
        ("halftone_tiles_xor", "truchet"),
        ("halftone_tiles_and", "truchet"),
        ("halftone_tiles_xnor", "truchet"),
        ("halftone_tiles_replace", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (One pattern, arithmetic and MMR; large and tall patterns; pattern
/// widths at 128, 129 and 255 pixels.)
#[test]
fn patterns_of_every_size_decode_to_their_reference() {
    check_all(&[
        ("halftone_single_pattern", "truchet"),
        ("halftone_single_pattern_mmr", "truchet"),
        ("halftone_large_patterns", "truchet"),
        ("halftone_pattern_width_128", "truchet"),
        ("halftone_pattern_width_129", "truchet"),
        ("halftone_pattern_width_255", "truchet"),
        ("halftone_tall_patterns", "truchet"),
    ]);
}
