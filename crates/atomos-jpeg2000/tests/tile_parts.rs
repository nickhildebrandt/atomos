// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/tile_parts.rs` at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the names as sentences and the trace lines are
// atomos's own.

//! Tile-parts, each stream against upstream's reference picture: a tile
//! split by resolution, layer and component, tile-parts interleaved,
//! `TNsot` and `Psot` of zero or wrong, and codestreams that end early, late
//! or with bytes they should not have.

mod common;

use common::{check, reference};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_tile_split_by_resolution_decodes_to_its_reference() {
    check("tile_parts_split_resolution", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_tile_split_by_layer_decodes_to_its_reference() {
    check("tile_parts_split_layer", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_tile_split_by_component_decodes_to_its_reference() {
    check("tile_parts_split_component", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn the_tile_parts_of_tiles_interleaved_decode_to_their_reference() {
    check("tile_parts_interleaved", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_tnsot_of_zero_decodes_to_its_reference() {
    check("tile_parts_tnsot_zero", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_tnsot_too_small_decodes_to_its_reference() {
    check("tile_parts_tnsot_too_small", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (A `TPsot` that wraps past 255.)
#[test]
fn a_tile_part_index_overflowing_decodes_to_its_reference() {
    check("tile_parts_index_overflow", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Psot 0: the last tile-part runs to the end.)
#[test]
fn a_psot_of_zero_decodes_to_its_reference() {
    check("tile_parts_psot_zero", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_psot_of_zero_before_padding_decodes_to_its_reference() {
    check("tile_parts_psot_zero_padding", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_missing_eoc_decodes_to_its_reference() {
    check("tile_parts_missing_eoc", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn bytes_after_the_eoc_are_ignored() {
    check("tile_parts_bytes_after_eoc", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn garbage_before_the_eoc_is_ignored() {
    check("tile_parts_garbage_before_eoc", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_codestream_cut_at_its_end_decodes_to_its_reference() {
    check("tile_parts_truncated_end", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn packet_data_trailing_a_tile_part_are_ignored() {
    check("tile_parts_trailing_packet_data", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
/// (Its later layers cut: decoded as far as they go.)
#[test]
fn a_codestream_cut_in_its_layers_decodes_to_its_reference() {
    check(
        "tile_parts_truncated_layers",
        &reference("tile_parts_truncated_layers"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_tile_part_of_only_its_sot_adds_nothing() {
    check("tile_parts_sot_only_tile_part", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_cod_and_qcd_in_a_later_tile_part_decode_to_their_reference() {
    check(
        "tile_parts_cod_qcd_in_later_tile_part",
        &reference("main_r"),
    );
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_codestream_cut_in_a_packet_header_decodes_to_its_reference() {
    check(
        "tile_parts_truncated_in_packet_header",
        &reference("tile_parts_truncated_in_packet_header"),
    );
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_codestream_cut_in_a_packet_body_decodes_to_its_reference() {
    check(
        "tile_parts_truncated_in_packet_body",
        &reference("tile_parts_truncated_in_packet_body"),
    );
}
