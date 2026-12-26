// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/mct.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the names as sentences and the trace lines are
// atomos's own.

//! The multiple component transforms of T.800 Annex G, each stream
//! against upstream's reference picture: the reversible one over three,
//! four and five components and signed ones, ignored for one component,
//! the irreversible one, set by a tile's COD, and a raw codestream
//! guessed to be YCbCr.

mod common;

use common::{check, check_components, reference};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_reversible_component_transform_decodes_to_its_reference() {
    check("mct_rct", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (The fourth component left as it is.)
#[test]
fn the_reversible_transform_over_four_components_decodes_to_its_reference() {
    check("mct_rct_four_components", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn the_reversible_transform_over_five_components_decodes_to_its_reference() {
    check_components("mct_rct_five_components", &reference("main_rgbar"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_transform_of_signed_components_decodes_to_its_reference() {
    check("mct_signed_components", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (A transform signalled for one component does nothing.)
#[test]
fn a_transform_over_one_component_is_ignored() {
    check("mct_one_component_ignored", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// (Chroma subsampled alike: taken for YCbCr.)
#[test]
fn a_raw_codestream_with_subsampled_chroma_is_converted_from_ycbcr() {
    check("mct_raw_ycbcr_guess", &reference("mct_raw_ycbcr_guess"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (Within 3: the 9-7 wavelet and the transform in floating point.)
#[test]
fn the_irreversible_component_transform_decodes_to_its_reference() {
    check("mct_ict", &reference("main_rgb").tolerance(3));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
#[test]
fn a_tile_cod_turning_the_transform_on_decodes_to_its_reference() {
    check("mct_tile_cod_on", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn a_tile_cod_transform_over_subsampled_components_decodes_to_its_reference() {
    check(
        "mct_tile_cod_subsampled",
        &reference("main_rgb_sub_2x2_2x2_2x2"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn a_tile_cod_changing_the_wavelet_decodes_to_its_reference() {
    check("mct_tile_cod_wavelet", &reference("main_rgb").tolerance(3));
}
