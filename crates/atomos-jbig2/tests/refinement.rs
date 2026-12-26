// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/refinement.rs` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the grouping by partition and the stream written by
// hand are atomos's own.

//! Generic refinement regions (T.88 section 6.3): both templates, typical
//! prediction, custom adaptive pixels, and the reference each refines --
//! an intermediate region, a refined region, the page -- or is too small
//! to refine.

mod common;

use atomos_jbig2::Error;

use common::{
    IMMEDIATE_REFINEMENT_REGION, INTERMEDIATE_GENERIC_REGION, INTERMEDIATE_REFINEMENT_REGION,
    NOMINAL_PIXELS, check, check_all, decode_embedded, embedded, generic_region_data,
    region_information, segment,
};

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
/// (Section 7.4.7.5: a refinement refines the region it refers to; one of
/// 16 by 16 pixels referring to a region of 8 by 8 is refused.)
#[test]
fn a_refinement_larger_than_its_reference_is_refused() {
    let reference = generic_region_data((8, 8), 0, 0x00, &NOMINAL_PIXELS, &[]);
    let mut refinement = region_information(16, 16);
    refinement.push(0x01);
    let page = embedded(
        16,
        16,
        0,
        &[
            segment(1, INTERMEDIATE_GENERIC_REGION, &[], 1, &reference),
            segment(2, INTERMEDIATE_REFINEMENT_REGION, &[1], 1, &refinement),
        ],
    );
    assert_eq!(decode_embedded(&page).map(drop), Err(Error::RegionSize));
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
/// (TPGRON, section 6.3.5.6: a refinement of the white page with no data,
/// whose first decision of a fresh context is 1, makes the first row
/// typical; every neighbourhood is uniform, so the row is the page's,
/// white.)
#[test]
fn a_typical_row_refining_a_white_page_stays_white() {
    let mut refinement = region_information(64, 4);
    refinement.push(0x03);
    let page = embedded(
        64,
        4,
        0,
        &[segment(1, IMMEDIATE_REFINEMENT_REGION, &[], 1, &refinement)],
    );
    let bitmap = decode_embedded(&page).expect("the refinement decodes");
    assert_eq!(bitmap.rows().next(), Some(&[0_u8; 8][..]), "the first row");
}

/// Verifies: REQ-PDF-20. Technique: combinatorial. Oracle: reference.
/// (Templates 0 and 1, with and without TPGRON, and template 0 with its
/// adaptive pixels moved.)
#[test]
fn every_refinement_template_decodes_to_its_reference() {
    check_all(&[
        ("refine_template0", "truchet"),
        ("refine_template1", "truchet"),
        ("refine_template0_tpgron", "truchet"),
        ("refine_template1_tpgron", "truchet"),
        ("refine_template0_custom_at", "truchet"),
        ("refine_template0_custom_at_tpgron", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (The reference of a refinement: a lossless refinement, a region
/// refined twice, the whole page and a part of it, section 7.4.7.5.)
#[test]
fn every_kind_of_reference_refines_to_its_reference() {
    check_all(&[
        ("refine_lossless", "truchet"),
        ("refine_refined_region", "truchet"),
        ("refine_page", "truchet"),
        ("refine_page_part", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (Refinement data whose trailing 0xFF 0x7F pairs are left out, Annex
/// E.3.4.)
#[test]
fn refinement_data_with_its_trailing_bytes_stripped_decodes_to_its_reference() {
    check("refine_trailing_7fff_stripped_many", "truchet");
}
