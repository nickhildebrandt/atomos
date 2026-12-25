// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/palette.rs` and `tests/errors.rs` at
// upstream commit abc33a272 by Laurenz Stampfl and the hayro authors,
// under Apache-2.0 OR MIT (ATTRIBUTION.md); the names as sentences, the
// header of an image whose indices stay unresolved and the trace lines
// are atomos's own.

//! Palettes (T.800 I.5.3.4 and I.5.3.5), each against upstream's
//! reference picture: resolved, tiled, small, of four-bit entries, with
//! indices past its end, a channel definition, signed indices and a
//! component mapping outside the header box; and left unresolved, as
//! PDF's `/Indexed` colour space needs. Upstream's strict test of a
//! column deeper than 8 bits is not applicable: there is no strict mode.

mod common;

use atomos_jpeg2000::{ColourSpace, Image, Settings};

use common::{check, check_with, reference, stream, unlimited};

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_palette_is_resolved_to_its_reference() {
    check("palette_basic", &reference("palette_basic"));
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn a_palette_over_tiles_is_resolved_to_its_reference() {
    check("palette_tiled", &reference("palette_basic"));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
#[test]
fn a_small_palette_is_resolved_to_its_reference() {
    check("palette_small", &reference("palette_small"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn a_palette_of_four_bit_entries_is_resolved_to_its_reference() {
    check(
        "palette_four_bit_entries",
        &reference("palette_four_bit_entries"),
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: reference.
/// (An index past the palette's end takes its last entry.)
#[test]
fn indices_past_the_palette_are_resolved_to_their_reference() {
    check(
        "palette_out_of_range_indices",
        &reference("palette_out_of_range_indices"),
    );
}

/// Verifies: REQ-PDF-19. Technique: combinatorial. Oracle: reference.
#[test]
fn a_palette_with_a_channel_definition_is_resolved_to_its_reference() {
    check("palette_cdef", &reference("palette_basic"));
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
#[test]
fn signed_indices_are_resolved_to_their_reference() {
    check("palette_signed_indices", &reference("palette_basic"));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: reference.
#[test]
fn a_component_mapping_outside_the_header_box_is_found() {
    check("palette_cmap_outside_jp2h", &reference("palette_basic"));
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// (Unresolved: the indices as one grey channel, no alpha.)
#[test]
fn a_palette_left_unresolved_decodes_to_its_indices() {
    let settings = Settings {
        resolve_palette_indices: false,
        ..Settings::default()
    };
    check_with("palette_basic", &settings, &reference("palette_unresolved"));
    let data = stream("palette_basic");
    let budget = unlimited();
    let image = Image::read(&data, &settings, &budget).expect("the file reads");
    assert_eq!(image.colour_space(), &ColourSpace::Grey);
    assert!(!image.has_alpha());
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: reference.
/// (A column deeper than 8 bits: the palette is ignored, the indices
/// decode as they are.)
#[test]
fn a_palette_column_too_deep_is_ignored() {
    check(
        "errors_palette_column_too_deep",
        &reference("palette_unresolved"),
    );
}
