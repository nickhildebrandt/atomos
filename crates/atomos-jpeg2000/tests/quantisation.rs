// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/quantization.rs` and `tests/roi.rs` at
// upstream commit abc33a272 by Laurenz Stampfl and the hayro authors,
// under Apache-2.0 OR MIT (ATTRIBUTION.md); the names as sentences and
// the trace lines are atomos's own.

//! Quantisation (T.800 Annex E) and the region of interest (Annex H),
//! each stream against upstream's reference picture within the
//! tolerance upstream states for its lossy coding.

mod common;

use common::{check, reference};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn irreversible_quantisation_decodes_to_its_reference() {
    check(
        "quantization_irreversible",
        &reference("main_r").tolerance(2),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn irreversible_quantisation_of_twelve_bits_decodes_to_its_reference() {
    check(
        "quantization_irreversible_12bit",
        &reference("main_r_12bit").tolerance(1),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn irreversible_quantisation_of_sixteen_bits_decodes_to_its_reference() {
    check(
        "quantization_irreversible_16bit",
        &reference("stress_16bit").tolerance(1),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (Step sizes derived from the LL band's, T.800 E-5.)
#[test]
fn scalar_derived_quantisation_decodes_to_its_reference() {
    check(
        "quantization_scalar_derived",
        &reference("main_r").tolerance(1),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn irreversible_quantisation_in_tiny_tiles_decodes_to_its_reference() {
    check(
        "quantization_irreversible_tiny_tiles",
        &reference("main_rgb_crop_50_40_12_12").tolerance(2),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn lossy_layers_decode_to_their_reference() {
    check(
        "quantization_lossy_layers",
        &reference("quantization_lossy_layers").tolerance(1),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn an_irreversible_stream_cut_to_a_rate_decodes_to_its_reference() {
    check(
        "quantization_irreversible_rate",
        &reference("quantization_irreversible_rate").tolerance(1),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn irreversible_tiles_at_an_offset_decode_to_their_reference() {
    check(
        "quantization_irreversible_tiles_offset",
        &reference("quantization_irreversible_tiles_offset"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn an_irreversible_image_at_a_large_offset_decodes_to_its_reference() {
    check(
        "quantization_irreversible_offset_large",
        &reference("quantization_irreversible_offset_large"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn reversible_lossy_layers_decode_to_their_reference() {
    check(
        "quantization_reversible_lossy_layers",
        &reference("quantization_reversible_lossy_layers"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (The maximum shift method of T.800 H.1.)
#[test]
fn a_region_of_interest_decodes_to_its_reference() {
    check("roi_reversible", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
#[test]
fn a_tile_parts_rgn_overrides_the_main_headers() {
    check("roi_tile_part_override", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn an_irreversible_region_of_interest_decodes_to_its_reference() {
    check("roi_irreversible", &reference("main_rgb").tolerance(3));
}
