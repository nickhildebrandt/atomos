// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/tests/palette.rs`,
//! `hayro-jpeg2000/tests/errors.rs`; the names as sentences, the header of an
//! image whose indices stay unresolved and the trace lines are atomos's own.
//!
//! Palettes (T.800 I.5.3.4 and I.5.3.5), each against upstream's
//! reference picture: resolved, tiled, small, of four-bit entries, with
//! indices past its end, a channel definition, signed indices and a
//! component mapping outside the header box; and left unresolved, as
//! PDF's `/Indexed` colour space needs. Upstream's strict test of a
//! column deeper than 8 bits is not applicable: there is no strict mode.
//! A palette whose header box follows the codestream is read before the
//! codestream all the same (attack-r30, pdf.md D14), and a file's first
//! header box and first codestream are the ones read.

mod common;

use atomos_budget::Resource;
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

/// The top-level boxes of the JP2 file `data`, each whole: its length,
/// type and contents (T.800 I.4; none of the fixture's is of `XLBox` or
/// of a length of 0).
fn top_level_boxes(data: &[u8]) -> Vec<&[u8]> {
    let mut boxes = Vec::new();
    let mut rest = data;
    while let Some(length) = rest.first_chunk::<4>() {
        let length = usize::try_from(u32::from_be_bytes(*length)).expect("a length fits");
        let (whole, after) = rest.split_at(length);
        boxes.push(whole);
        rest = after;
    }
    boxes
}

/// The size, channels and samples of `data`, read with `settings` and
/// decoded at the full resolution, every byte given back after.
fn picture_of(data: &[u8], settings: &Settings) -> (u32, u32, usize, Vec<u8>) {
    let budget = unlimited();
    let image = Image::read(data, settings, &budget).expect("the file reads");
    assert_eq!(image.decoded_size(), (image.width(), image.height()));
    let decoded = image.decode(&budget).expect("the file decodes");
    let picture = (
        decoded.width(),
        decoded.height(),
        decoded.channels(),
        decoded.samples().to_vec(),
    );
    drop((decoded, image));
    assert_eq!(budget.drawn(Resource::Bytes), 0);
    picture
}

/// Verifies: REQ-PDF-19. Technique: metamorphic (the palette's file with
/// its header box moved behind the codestream box, each read at a size of
/// 1 by 1, the least a reduction can reach). Oracle: relation (T.800
/// I.5.3.4: a palette's indices are resolved at the full resolution, and
/// the order of the boxes changes none of the file's samples: the header
/// box is read before the codestream's reduction is chosen, wherever it
/// lies, so the indices are never those of a reduced resolution's
/// wavelet).
/// Escape: ESC-116.
#[test]
fn a_palette_after_the_codestream_is_resolved_at_the_full_resolution() {
    let data = stream("palette_basic");
    let boxes = top_level_boxes(&data);
    let names: Vec<&[u8]> = boxes.iter().map(|whole| &whole[4..8]).collect();
    assert_eq!(names, [b"jP  ".as_slice(), b"ftyp", b"jp2h", b"jp2c"]);
    let reordered = [boxes[0], boxes[1], boxes[3], boxes[2]].concat();
    for resolve_palette_indices in [true, false] {
        let settings = Settings {
            resolve_palette_indices,
            target_size: Some((1, 1)),
        };
        let in_order = picture_of(&data, &settings);
        assert_eq!(picture_of(&reordered, &settings), in_order);
        assert_eq!(
            in_order,
            picture_of(
                &data,
                &Settings {
                    resolve_palette_indices,
                    target_size: None
                }
            )
        );
    }
}

/// The box named `name` among `boxes`.
fn named<'a>(boxes: &[&'a [u8]], name: &[u8]) -> &'a [u8] {
    boxes
        .iter()
        .find(|whole| &whole[4..8] == name)
        .expect("the box is there")
}

/// Verifies: REQ-PDF-19. Technique: metamorphic (the palette's file with
/// another file's header box and codestream box put after its own, in the
/// order of T.800 I.2.2 and with each header box after its codestream).
/// Oracle: specification (I.5.3: a file holds one header box, so a second
/// is passed over; I.5.4: a reader decodes the first codestream and
/// ignores those after it -- the file decodes as the palette's alone).
/// Escape: ESC-116.
#[test]
fn the_first_header_box_and_the_first_codestream_are_read() {
    let data = stream("palette_basic");
    let other = stream("jp2_colr_srgb");
    let (own, others) = (top_level_boxes(&data), top_level_boxes(&other));
    let (header, codestream) = (named(&own, b"jp2h"), named(&own, b"jp2c"));
    let (other_header, other_codestream) = (named(&others, b"jp2h"), named(&others, b"jp2c"));
    let settings = Settings {
        resolve_palette_indices: true,
        target_size: None,
    };
    let alone = picture_of(&data, &settings);
    assert_ne!(picture_of(&other, &settings), alone);
    for boxes in [
        [header, codestream, other_header, other_codestream],
        [codestream, header, other_codestream, other_header],
    ] {
        let mut parts = vec![own[0], own[1]];
        parts.extend(boxes);
        assert_eq!(picture_of(&parts.concat(), &settings), alone);
    }
}
