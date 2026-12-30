// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/generic.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the grouping by partition and the streams written by
// hand are atomos's own.

//! Generic regions (T.88 section 6.2): the four templates, their
//! adaptive pixels at nominal and custom places, the extended template,
//! typical prediction, MMR, a region of unknown length, arithmetic data
//! whose trailing bytes were stripped, and the regions refused or left
//! off their page.

mod common;

use atomos_budget::{Exhausted, Resource, Stop};
use atomos_jbig2::{Error, File};

use common::{
    IMMEDIATE_GENERIC_REGION, INTERMEDIATE_GENERIC_REGION, NOMINAL_PIXELS, check, check_all,
    check_picture, crop, decode_embedded, embedded, generic_region_data, limited, reference,
    segment, stream, unlimited,
};

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (Each of templates 0 to 3 with its adaptive pixels at their nominal
/// places.)
#[test]
fn every_template_with_nominal_adaptive_pixels_decodes_to_its_reference() {
    check_all(&[
        ("generic_template0", "truchet"),
        ("generic_template1", "truchet"),
        ("generic_template2", "truchet"),
        ("generic_template3", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (Adaptive pixels moved from their nominal places, and the extended
/// template 0 of twelve, at nominal and custom places.)
#[test]
fn every_template_with_custom_adaptive_pixels_decodes_to_its_reference() {
    check_all(&[
        ("generic_template0_custom_at", "truchet"),
        ("generic_template1_custom_at", "truchet"),
        ("generic_template2_custom_at", "truchet"),
        ("generic_template3_custom_at", "truchet"),
        ("generic_template0_ext", "truchet"),
        ("generic_template0_ext_custom_at", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: combinatorial. Oracle: reference.
/// (Typical prediction, TPGDON, with each template, at nominal and custom
/// adaptive pixels.)
#[test]
fn typical_prediction_with_every_template_decodes_to_its_reference() {
    check_all(&[
        ("generic_template0_tpgdon", "maze"),
        ("generic_template1_tpgdon", "maze"),
        ("generic_template2_tpgdon", "maze"),
        ("generic_template3_tpgdon", "maze"),
        ("generic_template0_custom_at_tpgdon", "maze"),
        ("generic_template1_custom_at_tpgdon", "maze"),
        ("generic_template2_custom_at_tpgdon", "maze"),
        ("generic_template3_custom_at_tpgdon", "maze"),
        ("generic_template0_ext_custom_at_tpgdon", "maze"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (MMR coding, through atomos-ccitt.)
#[test]
fn an_mmr_region_decodes_to_its_reference() {
    check("generic_mmr", "truchet");
}

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: reference.
/// (A data length of 0xFFFFFFFF, its end found by the end marker and the
/// row count after it, section 7.2.7: arithmetic, MMR and with custom
/// adaptive pixels.)
#[test]
fn a_region_of_unknown_length_decodes_to_its_reference() {
    check_all(&[
        ("generic_unknown_length", "truchet"),
        ("generic_unknown_length_mmr", "truchet"),
        ("generic_unknown_length_custom_at", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (Trailing 0xFF 0x7F pairs left out of the arithmetic data, Annex
/// E.3.4: once and many times.)
#[test]
fn arithmetic_data_with_its_trailing_bytes_stripped_decodes_to_its_reference() {
    check_all(&[
        ("generic_trailing_7fff_stripped", "honeycomb"),
        ("generic_trailing_7fff_stripped_many", "truchet"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (A region 32 pixels wide: each row ends with a whole word.)
#[test]
fn a_row_ending_in_whole_words_decodes_to_its_reference() {
    check_picture(
        "generic_row_ending_in_full_chunks",
        &crop(&reference("truchet"), (0, 30, 32, 23)),
    );
}

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
/// (An adaptive pixel at or after the pixel it is a context of, section
/// 6.2.5.4: below it, and on its row at it.)
#[test]
fn an_adaptive_pixel_at_or_after_its_pixel_is_refused() {
    for pixel in [[0x00, 0x01], [0x00, 0x00]] {
        let mut pixels = NOMINAL_PIXELS;
        pixels[..2].copy_from_slice(&pixel);
        let region = generic_region_data((8, 8), 0, 0x00, &pixels, &[]);
        let data = embedded(
            8,
            8,
            0,
            &[segment(1, INTERMEDIATE_GENERIC_REGION, &[], 1, &region)],
        );
        assert_eq!(
            decode_embedded(&data).map(drop),
            Err(Error::AdaptivePixel),
            "{pixel:?}"
        );
    }
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
/// (Typical prediction with moved adaptive pixels, section 6.2.5.7, step
/// 3 b: no data, whose first decision of a fresh context is 1, makes the
/// first row typical, a copy of the white row above it.)
#[test]
fn a_typically_predicted_first_row_stays_white() {
    let mut pixels = NOMINAL_PIXELS;
    pixels[0] = 0x02;
    let region = generic_region_data((8, 2), 0, 0x08, &pixels, &[]);
    let data = embedded(
        8,
        2,
        0,
        &[segment(1, IMMEDIATE_GENERIC_REGION, &[], 1, &region)],
    );
    let bitmap = decode_embedded(&data).expect("the page decodes");
    assert_eq!(bitmap.bytes()[0], 0, "the first row");
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
/// (Regions of no row and of no column: nothing is decoded, and the page
/// stays white.)
#[test]
fn a_region_of_no_pixel_decodes_to_nothing() {
    for (width, height) in [(8, 0), (0, 8)] {
        let region = generic_region_data((width, height), 0, 0x00, &NOMINAL_PIXELS, &[]);
        let data = embedded(
            8,
            2,
            0,
            &[segment(1, INTERMEDIATE_GENERIC_REGION, &[], 1, &region)],
        );
        let bitmap = decode_embedded(&data).expect("the page decodes");
        assert_eq!(bitmap.bytes(), [0, 0], "{width} by {height}");
    }
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
/// (An immediate region of unknown length whose row count after its end
/// marker, section 7.4.6.4, is more than its height: it is left off the
/// page.)
#[test]
fn a_row_count_past_the_regions_height_leaves_it_off_the_page() {
    let region = generic_region_data(
        (8, 2),
        0,
        0x00,
        &NOMINAL_PIXELS,
        &[0x00, 0x00, 0xFF, 0xAC, 0, 0, 0, 3],
    );
    let mut header = segment(1, IMMEDIATE_GENERIC_REGION, &[], 1, &[]);
    let length = header.len() - 4;
    header[length..].copy_from_slice(&u32::MAX.to_be_bytes());
    header.extend_from_slice(&region);

    let data = embedded(8, 2, 0, &[header]);
    let bitmap = decode_embedded(&data).expect("the page decodes");
    assert_eq!(bitmap.bytes(), [0, 0]);
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: specification.
/// (MMR data that begins with T.6's extension code 0000001, which PDF's
/// decoders do not take: the region keeps the rows decoded before --
/// none -- and the page decodes, as PDF readers decode it.)
#[test]
fn mmr_data_that_breaks_off_leaves_the_rows_decoded_before() {
    let region = generic_region_data((8, 2), 0, 0x01, &[], &[0x02, 0xFF]);
    let data = embedded(
        8,
        2,
        0,
        &[segment(1, IMMEDIATE_GENERIC_REGION, &[], 1, &region)],
    );
    let bitmap = decode_embedded(&data).expect("the page decodes");
    assert_eq!(bitmap.bytes(), [0, 0]);
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// (An MMR region whose rows atomos-ccitt hands over is stopped by the
/// budget's work from within the MMR decoder.)
#[test]
fn an_mmr_region_is_stopped_by_fuel() {
    let data = stream("generic_mmr");
    let file = File::read(&data, &unlimited()).expect("the file reads");
    let page = file.page(0).expect("a page");
    let result = page.decode(&limited(u64::MAX, 10)).map(drop);
    assert!(
        matches!(
            result,
            Err(Error::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Work,
                ..
            })))
        ),
        "{result:?}"
    );
}
