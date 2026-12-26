// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/codestream.rs` at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the names as sentences and the trace lines are
// atomos's own.

//! Raw codestreams through the public API, each against upstream's
//! reference picture: sizes and offsets, tiles, precisions and signed
//! samples, subsampling, decomposition levels, code-block and precinct
//! sizes, guard bits, the optional markers, more components than colour
//! channels, samples beyond their range, and tile-part headers that
//! change the coding style and quantisation.

mod common;

use common::{check, check_components, reference};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (The base case: one grey component, 128 by 96.)
#[test]
fn a_grey_codestream_decodes_to_its_reference() {
    check("codestream_gray", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Odd width and height.)
#[test]
fn an_image_of_odd_size_decodes_to_its_reference() {
    check("codestream_odd_size", &reference("main_r_crop_5_3_61_47"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Three by five samples.)
#[test]
fn a_tiny_image_decodes_to_its_reference() {
    check("codestream_tiny", &reference("main_r_crop_60_40_3_5"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (A height of one.)
#[test]
fn an_image_of_a_single_row_decodes_to_its_reference() {
    check(
        "codestream_single_row",
        &reference("main_r_crop_0_45_128_1"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (A height of one at an odd vertical offset.)
#[test]
fn a_single_row_at_an_odd_offset_decodes_to_its_reference() {
    check(
        "codestream_single_row_odd_offset",
        &reference("main_r_crop_0_45_128_1"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Five columns, the second component subsampled, at an offset.)
#[test]
fn a_tall_narrow_subsampled_image_at_an_offset_decodes_to_its_reference() {
    check(
        "codestream_tall_narrow_subsampled_offset",
        &reference("main_rg_crop_40_0_5_96_sub_1x1_2x1_at_123_0"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn an_image_at_an_offset_decodes_to_its_reference() {
    check("codestream_offset", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn an_image_at_a_large_offset_decodes_to_its_reference() {
    check("codestream_offset_large", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (Tiles that the image's edge cuts.)
#[test]
fn partial_tiles_decode_to_their_reference() {
    check("codestream_tiles_partial", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn many_tiles_at_an_offset_decode_to_their_reference() {
    check("codestream_tiles_offset_many", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_tile_larger_than_the_image_decodes_to_its_reference() {
    check("codestream_tile_larger_than_image", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn four_bit_samples_decode_to_their_reference() {
    check("codestream_precision_4", &reference("main_r_4bit"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn ten_bit_samples_decode_to_their_reference() {
    check("codestream_precision_10", &reference("main_r_10bit"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn twelve_bit_samples_decode_to_their_reference() {
    check("codestream_precision_12", &reference("main_r_12bit"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn sixteen_bit_samples_decode_to_their_reference() {
    check("codestream_precision_16", &reference("main_r_16bit"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (Five, five, five and one bits.)
#[test]
fn components_of_mixed_precision_decode_to_their_reference() {
    check(
        "codestream_precision_mixed",
        &reference("main_rgba_5_5_5_1bit"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn signed_four_bit_samples_decode_to_their_reference() {
    check("codestream_signed_4", &reference("main_r_4bit"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn signed_twelve_bit_samples_decode_to_their_reference() {
    check("codestream_signed_12", &reference("main_r_12bit"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn signed_sixteen_bit_samples_decode_to_their_reference() {
    check("codestream_signed_16", &reference("main_r_16bit"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_component_subsampled_two_by_one_decodes_to_its_reference() {
    check(
        "codestream_subsampling_2x1",
        &reference("main_rg_sub_1x1_2x1"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_component_subsampled_one_by_two_decodes_to_its_reference() {
    check(
        "codestream_subsampling_1x2",
        &reference("main_rg_sub_1x1_1x2"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_component_subsampled_two_by_two_decodes_to_its_reference() {
    check(
        "codestream_subsampling_2x2",
        &reference("main_rg_sub_1x1_2x2"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_component_subsampled_four_by_one_decodes_to_its_reference() {
    check(
        "codestream_subsampling_4x1",
        &reference("main_rg_sub_1x1_4x1"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_component_subsampled_four_by_four_decodes_to_its_reference() {
    check(
        "codestream_subsampling_4x4",
        &reference("main_rg_sub_1x1_4x4"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Eleven by five and thirteen by six.)
#[test]
fn components_subsampled_by_odd_factors_decode_to_their_reference() {
    check(
        "codestream_subsampling_odd_factors",
        &reference("main_rgb_sub_1x1_11x5_13x6"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn each_component_subsampled_its_own_way_decodes_to_its_reference() {
    check(
        "codestream_subsampling_per_component",
        &reference("main_rgba_sub_1x1_1x2_2x1_2x2"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn every_component_subsampled_decodes_to_its_reference() {
    check(
        "codestream_subsampling_all_components",
        &reference("main_rgb_sub_2x2_2x2_2x2"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn every_component_subsampled_by_odd_factors_decodes_to_its_reference() {
    check(
        "codestream_subsampling_all_odd",
        &reference("main_rgb_sub_17x7_17x7_17x7"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn a_subsampled_image_at_an_offset_decodes_to_its_reference() {
    check(
        "codestream_subsampling_with_offset",
        &reference("main_r_sub_5x3_at_1_160"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn no_decomposition_level_decodes_to_its_reference() {
    check("codestream_levels_0", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn one_decomposition_level_decodes_to_its_reference() {
    check("codestream_levels_1", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn eight_decomposition_levels_decode_to_their_reference() {
    check("codestream_levels_8", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (More levels than the size halves to one.)
#[test]
fn more_decomposition_levels_than_the_size_has_decode_to_their_reference() {
    check(
        "codestream_levels_more_than_size",
        &reference("main_r_crop_10_10_17_9"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn code_blocks_of_four_by_sixteen_decode_to_their_reference() {
    check("codestream_codeblock_4x16", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn code_blocks_of_eight_by_sixty_four_decode_to_their_reference() {
    check("codestream_codeblock_8x64", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn code_blocks_of_sixty_four_by_thirty_two_decode_to_their_reference() {
    check("codestream_codeblock_64x32", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn code_blocks_of_thirty_two_by_thirty_two_decode_to_their_reference() {
    check("codestream_codeblock_32x32", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn code_blocks_of_one_hundred_and_twenty_eight_by_thirty_two_decode_to_their_reference() {
    check("codestream_codeblock_128x32", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Code-blocks larger than their precincts.)
#[test]
fn code_blocks_limited_by_their_precincts_decode_to_their_reference() {
    check(
        "codestream_codeblock_precinct_limited",
        &reference("main_r"),
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn precincts_decode_to_their_reference() {
    check("codestream_precincts", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn precincts_that_are_not_square_decode_to_their_reference() {
    check("codestream_precincts_non_square", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn precincts_of_one_by_one_decode_to_their_reference() {
    check(
        "codestream_precincts_1x1",
        &reference("main_r_crop_40_30_8_12"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn no_guard_bits_decode_to_their_reference() {
    check("codestream_guard_bits_zero", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn many_guard_bits_decode_to_their_reference() {
    check("codestream_guard_bits_high", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_tlm_marker_is_read_past() {
    check("codestream_tlm", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_plt_marker_is_read_past() {
    check("codestream_plt", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (Five components, side by side.)
#[test]
fn five_components_decode_to_their_reference() {
    check_components("codestream_components_5", &reference("main_rgbar"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn five_components_two_subsampled_decode_to_their_reference() {
    check_components(
        "codestream_components_5_subsampled",
        &reference("main_rgbar_sub_1x1_1x1_1x1_2x2_2x2"),
    );
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_crg_marker_is_read_past() {
    check("codestream_crg", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
/// (A marker of T.800 A.1.4's reserved range, with no segment.)
#[test]
fn a_reserved_marker_is_read_past() {
    check("codestream_reserved_marker", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_huge_tile_size_decodes_to_its_reference() {
    check("codestream_tile_size_huge", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (Samples the wavelet carries past their range are clamped.)
#[test]
fn samples_out_of_range_are_clamped_to_their_reference() {
    check(
        "codestream_out_of_range",
        &reference("codestream_out_of_range"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn signed_samples_out_of_range_are_clamped_to_their_reference() {
    check(
        "codestream_out_of_range_signed",
        &reference("codestream_out_of_range"),
    );
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_tile_cod_changing_the_progression_decodes_to_its_reference() {
    check("codestream_tile_cod_progression", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_tile_cod_changing_the_layers_decodes_to_its_reference() {
    check("codestream_tile_cod_layers", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_tile_cod_with_fewer_levels_decodes_to_its_reference() {
    check("codestream_tile_cod_fewer_levels", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_tile_qcd_decodes_to_its_reference() {
    check("codestream_tile_qcd", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn levels_per_component_decode_to_their_reference() {
    check("codestream_levels_per_component", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_coc_style_per_component_decodes_to_its_reference() {
    check("codestream_coc_style_per_component", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_qcc_per_component_decodes_to_its_reference() {
    check("codestream_qcc_per_component", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_tile_coc_and_qcc_decode_to_their_reference() {
    check("codestream_tile_coc_qcc", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_com_marker_in_a_tile_part_is_read_past() {
    check("codestream_com_in_tile_part", &reference("main_r"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
/// (The 9-7 wavelet on some components: within 1.)
#[test]
fn a_wavelet_per_component_decodes_to_its_reference() {
    check(
        "codestream_coc_wavelet_per_component",
        &reference("main_rgb").tolerance(1),
    );
}
