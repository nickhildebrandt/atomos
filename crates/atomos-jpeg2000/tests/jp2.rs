// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/jp2.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the names as sentences, the header's colour space and
// alpha read beside the samples, and the trace lines are atomos's own.

//! JP2 files (T.800 Annex I), each against upstream's reference picture:
//! enumerated colour spaces, alpha and channel definitions, the
//! bits-per-component box, other brands and boxes, box lengths of zero,
//! one and past the end, and the YCC spaces converted.

mod common;

use atomos_jpeg2000::ColourSpace;

use common::{assert_header, check, reference};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn an_srgb_file_decodes_to_its_reference() {
    check("jp2_colr_srgb", &reference("main_rgb"));
    assert_header("jp2_colr_srgb", |space| *space == ColourSpace::Rgb, false);
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_greyscale_file_decodes_to_its_reference() {
    check("jp2_colr_greyscale", &reference("main_r"));
    assert_header(
        "jp2_colr_greyscale",
        |space| *space == ColourSpace::Grey,
        false,
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn an_e_srgb_file_decodes_to_its_reference() {
    check("jp2_colr_esrgb", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn grey_with_alpha_decodes_to_its_reference() {
    check("jp2_gray_alpha", &reference("main_ra"));
    assert_header("jp2_gray_alpha", |space| *space == ColourSpace::Grey, true);
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (An opacity associated with the whole image, association 0.)
#[test]
fn alpha_for_the_whole_image_decodes_to_its_reference() {
    check("jp2_alpha_whole_image", &reference("main_ra"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn rgb_with_alpha_decodes_to_its_reference() {
    check("jp2_rgba", &reference("main_rgba"));
    assert_header("jp2_rgba", |space| *space == ColourSpace::Rgb, true);
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// (The opacity's component not last: it is put last.)
#[test]
fn alpha_defined_before_the_colours_comes_out_last() {
    check("jp2_cdef_alpha_not_last", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
#[test]
fn channels_defined_out_of_order_are_put_in_order() {
    check("jp2_cdef_reordered", &reference("main_rgba"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
/// (Depths given per component in a bits-per-component box.)
#[test]
fn a_bits_per_component_box_decodes_to_its_reference() {
    check("jp2_bpcc", &reference("main_rgba_5_5_5_1bit"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_jpx_brand_with_a_reader_requirements_box_decodes_to_its_reference() {
    check("jp2_jpx_brand_rreq", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn boxes_this_decoder_does_not_know_are_read_past() {
    check("jp2_extra_boxes", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
/// (A length of 1 and an eight-byte `XLBox`.)
#[test]
fn a_box_with_an_extended_length_decodes_to_its_reference() {
    check("jp2_xl_box", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_codestream_box_of_length_zero_runs_to_the_end() {
    check("jp2_jp2c_length_zero", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_box_longer_than_the_file_takes_the_rest() {
    check("jp2_box_longer_than_file", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_trailing_box_longer_than_the_file_is_ignored() {
    check("jp2_trailing_box_longer_than_file", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_trailing_box_of_length_zero_is_ignored() {
    check("jp2_trailing_zero_box", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
#[test]
fn a_second_image_header_box_is_ignored() {
    check("jp2_duplicate_ihdr", &reference("main_rgb"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn sycc_without_subsampling_is_converted_to_its_reference() {
    check("jp2_colr_sycc_444", &reference("jp2_colr_sycc_444"));
    assert_header(
        "jp2_colr_sycc_444",
        |space| *space == ColourSpace::Rgb,
        false,
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn sycc_subsampled_horizontally_is_converted_to_its_reference() {
    check("jp2_colr_sycc_422", &reference("jp2_colr_sycc_422"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn sycc_subsampled_both_ways_is_converted_to_its_reference() {
    check("jp2_colr_sycc_420", &reference("jp2_colr_sycc_420"));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// (The channel definition reversed: the conversion follows it.)
#[test]
fn sycc_with_its_channels_reversed_is_converted_to_its_reference() {
    check(
        "jp2_cdef_reversed_sycc",
        &reference("jp2_cdef_reversed_sycc"),
    );
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
#[test]
fn the_first_colour_specification_wins() {
    check("jp2_colr_first_wins", &reference("jp2_cdef_reversed_sycc"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn ycck_is_converted_to_its_reference() {
    check("jp2_colr_ycck", &reference("jp2_colr_ycck"));
    assert_header("jp2_colr_ycck", |space| *space == ColourSpace::Cmyk, false);
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn sycc_with_signed_chroma_is_converted_to_its_reference() {
    check(
        "jp2_colr_sycc_signed_chroma",
        &reference("jp2_colr_sycc_444"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn ycck_with_signed_chroma_is_converted_to_its_reference() {
    check("jp2_colr_ycck_signed_chroma", &reference("jp2_colr_ycck"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn sycc_of_mixed_precision_is_converted_to_its_reference() {
    check(
        "jp2_colr_sycc_mixed_precision",
        &reference("jp2_colr_sycc_mixed_precision"),
    );
}
