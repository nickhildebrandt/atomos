// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/packets.rs` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the names as sentences and the trace lines are
// atomos's own.

//! Packets, each stream against upstream's reference picture: the five
//! progression orders, SOP and EPH markers, layers, packet headers in
//! PPM and PPT markers, progression order changes in the main and tile
//! headers, 256 components and more, components of differing levels,
//! empty packets and a stuffing bit that is not zero.

mod common;

use common::{check, check_codestream_components, reference};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_layer_resolution_component_position_order_decodes_to_its_reference() {
    check("packets_progression_lrcp", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_resolution_layer_component_position_order_decodes_to_its_reference() {
    check("packets_progression_rlcp", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_resolution_position_component_layer_order_decodes_to_its_reference() {
    check("packets_progression_rpcl", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_position_component_resolution_layer_order_decodes_to_its_reference() {
    check("packets_progression_pcrl", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_component_position_resolution_layer_order_decodes_to_its_reference() {
    check("packets_progression_cprl", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn sop_markers_decode_to_their_reference() {
    check("packets_sop", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn eph_markers_decode_to_their_reference() {
    check("packets_eph", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn sop_and_eph_markers_decode_to_their_reference() {
    check("packets_sop_eph", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn many_layers_decode_to_their_reference() {
    check("packets_layers_many", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (Code-blocks first included in a later layer.)
#[test]
fn a_late_inclusion_decodes_to_its_reference() {
    check("packets_late_inclusion", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Lblock grown far past its start.)
#[test]
fn a_large_lblock_decodes_to_its_reference() {
    check(
        "packets_lblock_large",
        &reference("stress_16bit_crop_64_0_64_64"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (The nine-bit codeword of Table B.4.)
#[test]
fn the_longest_codeword_for_coding_passes_decodes_to_its_reference() {
    check(
        "packets_passes_codeword_long",
        &reference("stress_16bit_crop_64_0_64_64"),
    );
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_missing_sop_marker_decodes_to_its_reference() {
    check("packets_sop_missing", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn packet_headers_in_a_ppm_marker_decode_to_their_reference() {
    check("packets_ppm", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn packet_headers_in_a_ppm_marker_with_sop_and_eph_decode_to_their_reference() {
    check("packets_ppm_sop_eph", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn packet_headers_in_many_ppm_segments_decode_to_their_reference() {
    check("packets_ppm_many_segments", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (A tile-part's headers continued in the next PPM segment.)
#[test]
fn packet_headers_spanning_ppm_segments_decode_to_their_reference() {
    check("packets_ppm_spanning_segments", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn packet_headers_in_a_ppm_marker_for_many_tiles_decode_to_their_reference() {
    check("packets_ppm_many_tiles", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn packet_headers_in_a_ppt_marker_decode_to_their_reference() {
    check("packets_ppt", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn packet_headers_in_many_ppt_segments_decode_to_their_reference() {
    check("packets_ppt_many_segments", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn ppt_markers_with_sop_and_eph_in_tiny_tiles_decode_to_their_reference() {
    check(
        "packets_ppt_sop_eph_tiny_tiles",
        &reference("main_rgb_crop_50_40_12_12"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_progression_change_to_lrcp_decodes_to_its_reference() {
    check("packets_poc_lrcp", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_progression_change_to_rlcp_decodes_to_its_reference() {
    check("packets_poc_rlcp", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_progression_change_to_rpcl_decodes_to_its_reference() {
    check("packets_poc_rpcl", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_progression_change_to_pcrl_decodes_to_its_reference() {
    check("packets_poc_pcrl", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_progression_change_to_cprl_decodes_to_its_reference() {
    check("packets_poc_cprl", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_poc_marker_in_the_main_header_decodes_to_its_reference() {
    check("packets_poc_main_header", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// (A tile's POC in place of the main header's.)
#[test]
fn a_tile_poc_overrides_the_main_headers() {
    check(
        "packets_poc_main_header_tile_override",
        &reference("main_rgb"),
    );
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_poc_marker_per_tile_decodes_to_its_reference() {
    check("packets_poc_per_tile", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn progression_changes_over_ranges_decode_to_their_reference() {
    check("packets_poc_main_header_ranges", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Ends past the tile's layers, resolutions and components.)
#[test]
fn progression_changes_beyond_the_tile_are_cut_to_it() {
    check("packets_poc_clamped_values", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn progression_changes_over_subsampled_components_decode_to_their_reference() {
    check(
        "packets_poc_subsampled",
        &reference("main_rgb_sub_1x1_2x2_1x2"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn progression_changes_at_an_offset_decode_to_their_reference() {
    check("packets_poc_offset", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn progression_changes_over_tile_parts_decode_to_their_reference() {
    check("packets_poc_tile_parts", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (256 components, side by side: two-byte component numbers.)
#[test]
fn two_hundred_and_fifty_six_components_decode_to_their_reference() {
    check_codestream_components(
        "packets_components_256",
        1,
        &reference("main_rgba_cycled_256_crop_40_30_8_12"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (257 components, a change starting at component 256.)
#[test]
fn a_progression_change_from_component_256_decodes_to_its_reference() {
    check_codestream_components(
        "packets_poc_start_256",
        1,
        &reference("main_rgba_cycled_257_crop_40_30_8_12"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn components_of_differing_levels_in_lrcp_decode_to_their_reference() {
    check("packets_mixed_levels_lrcp", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn components_of_differing_levels_in_rlcp_decode_to_their_reference() {
    check("packets_mixed_levels_rlcp", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn components_of_differing_levels_in_rpcl_decode_to_their_reference() {
    check("packets_mixed_levels_rpcl", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn components_of_differing_levels_in_pcrl_decode_to_their_reference() {
    check("packets_mixed_levels_pcrl", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn components_of_differing_levels_in_cprl_decode_to_their_reference() {
    check("packets_mixed_levels_cprl", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn empty_packets_decode_to_their_reference() {
    check("packets_empty_packets", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn empty_packets_with_eph_markers_decode_to_their_reference() {
    check("packets_eph_empty_packets", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// (A tile's COD without the EPH the main header's has.)
#[test]
fn a_tile_cod_without_eph_decodes_to_its_reference() {
    check("packets_tile_cod_without_eph", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_stuffing_bit_that_is_not_zero_decodes_to_its_reference() {
    check(
        "packets_invalid_stuff_bit",
        &reference("packets_invalid_stuff_bit"),
    );
}
