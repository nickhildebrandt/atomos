// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/code_blocks.rs` at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the names as sentences and the trace lines are
// atomos's own.

//! The code-block coding styles of T.800 Table A.19, alone and together,
//! each against upstream's reference picture, and code-blocks whose
//! header or data say less or more than they should. Upstream's strict
//! test of the bypass running out of data is not applicable: there is
//! no strict mode.

mod common;

use common::{check, reference};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_arithmetic_coding_bypass_decodes_to_its_reference() {
    check("code_blocks_bypass", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_context_reset_decodes_to_its_reference() {
    check("code_blocks_reset", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_termination_on_each_pass_decodes_to_its_reference() {
    check("code_blocks_termall", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_vertically_causal_context_decodes_to_its_reference() {
    check("code_blocks_vcausal", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_predictable_termination_decodes_to_its_reference() {
    check("code_blocks_pterm", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_segmentation_symbols_decode_to_their_reference() {
    check("code_blocks_segsym", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn the_bypass_with_termination_on_each_pass_decodes_to_its_reference() {
    check("code_blocks_bypass_termall", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn the_bypass_with_predictable_termination_decodes_to_its_reference() {
    check("code_blocks_bypass_pterm", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn termination_on_each_pass_predictably_decodes_to_its_reference() {
    check("code_blocks_termall_pterm", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn the_bypass_terminated_on_each_pass_predictably_decodes_to_its_reference() {
    check("code_blocks_bypass_termall_pterm", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn the_context_reset_with_termination_on_each_pass_decodes_to_its_reference() {
    check("code_blocks_reset_termall", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn termination_on_each_pass_with_segmentation_symbols_decodes_to_its_reference() {
    check("code_blocks_termall_segsym", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn the_reset_termination_and_segmentation_symbols_decode_to_their_reference() {
    check("code_blocks_reset_termall_segsym", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn every_style_but_termination_on_each_pass_decodes_to_its_reference() {
    check("code_blocks_all_but_termall", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn every_style_but_predictable_termination_decodes_to_its_reference() {
    check("code_blocks_all_but_pterm", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn every_style_together_decodes_to_its_reference() {
    check("code_blocks_all_styles", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn termination_on_each_pass_over_layers_decodes_to_its_reference() {
    check("code_blocks_termall_layers", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn the_bypass_over_layers_decodes_to_its_reference() {
    check("code_blocks_bypass_layers", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (A bypass segment whose passes come in two layers.)
#[test]
fn a_bypass_segment_spanning_layers_decodes_to_its_reference() {
    check(
        "code_blocks_bypass_segment_spans_layers",
        &reference("main_r"),
    );
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
/// (More missing bit-planes than the sub-band has.)
#[test]
fn missing_bitplanes_beyond_the_sub_band_decode_to_their_reference() {
    check(
        "code_blocks_missing_bitplanes_exceed",
        &reference("code_blocks_missing_bitplanes_exceed"),
    );
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
/// (Raw bypass data that end early read as ones.)
#[test]
fn bypass_data_running_out_decode_to_their_reference() {
    check("code_blocks_bypass_data_exhausted", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn code_blocks_with_no_coding_pass_decode_to_their_reference() {
    check(
        "code_blocks_no_coding_passes",
        &reference("code_blocks_no_coding_passes"),
    );
}
