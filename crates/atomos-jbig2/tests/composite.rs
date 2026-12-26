// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/composite.rs` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the grouping by partition and the streams written by
// hand are atomos's own.

//! How regions go onto their page (T.88 sections 6.2.5.7 and 7.4.8.5):
//! the five combination operators for every kind of region, the page's
//! and a region's default pixel, regions past the page's edges, and the
//! operators T.88 does not define.

mod common;

use atomos_jbig2::Error;

use common::{
    INTERMEDIATE_GENERIC_REGION, NOMINAL_PIXELS, check_all, decode_embedded, embedded,
    generic_region_data, segment,
};

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: specification.
/// (Section 7.4.1.5 defines the external combination operators 0 to 4;
/// a region of 5, 6 or 7 is refused.)
#[test]
fn an_undefined_combination_operator_is_refused() {
    for operator in 5..=7 {
        let region = generic_region_data((8, 8), operator, 0x00, &NOMINAL_PIXELS, &[]);
        let page = embedded(
            8,
            8,
            0,
            &[segment(1, INTERMEDIATE_GENERIC_REGION, &[], 1, &region)],
        );
        assert_eq!(
            decode_embedded(&page).map(drop),
            Err(Error::CombinationOperator),
            "operator {operator}"
        );
    }
}

/// Verifies: REQ-PDF-20. Technique: combinatorial. Oracle: reference.
/// (OR, XOR, REPLACE, AND and XNOR, each with generic, refined, text and
/// halftone regions.)
#[test]
fn every_combination_operator_with_every_region_decodes_to_its_reference() {
    check_all(&[
        ("composite_or_xor_replace", "truchet"),
        ("composite_and_xnor", "truchet"),
        ("composite_or_xor_replace_refine", "truchet"),
        ("composite_and_xnor_refine", "truchet"),
        ("composite_or_xor_replace_text", "truchet"),
        ("composite_and_xnor_text", "truchet"),
        ("composite_or_xor_replace_halftone", "truchet"),
        ("composite_and_xnor_halftone", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: decision-table. Oracle: reference.
/// (The page's default pixel under AND, XNOR and REPLACE, a page's
/// combination operator override, and a region's own default pixel: the
/// cases where a region may or may not be decoded into the page itself.)
#[test]
fn default_pixels_and_operators_decide_the_page_and_decode_to_its_reference() {
    check_all(&[
        ("composite_page_replace", "truchet"),
        ("composite_page_default_pixel_and", "truchet"),
        ("composite_page_default_pixel_xnor", "truchet"),
        ("composite_page_default_pixel_replace", "truchet"),
        ("composite_region_default_pixel", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (Regions and a refinement region reaching past the page's edges: what
/// lies outside is cut off.)
#[test]
fn regions_past_the_pages_edges_are_cut_off() {
    check_all(&[
        ("composite_regions_outside_page", "truchet"),
        ("composite_refinement_region_outside_page", "truchet"),
    ]);
}
