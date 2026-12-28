// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Small fixtures damaged in every place: cut after each byte, and each
//! byte in turn set to 0x00, to 0xFF and to itself with one bit flipped.
//! Every damaged stream is read and decoded on a budget; none may panic,
//! a decode that succeeds has as many samples as its size and channels
//! say, and every byte comes back to the budget.

mod common;

use atomos_budget::{Budget, Limits, Resource};
use atomos_jpeg2000::{Image, Settings};

use common::stream;

/// `data` read and decoded with `settings`; asserts the invariants.
fn decode_damaged(data: &[u8], settings: &Settings, what: &str) {
    let budget = Budget::new(Limits {
        bytes: 64 << 20,
        work: 1 << 20,
    });
    if let Ok(image) = Image::read(data, settings, &budget) {
        let (width, height) = image.decoded_size();
        if let Ok(decoded) = image.decode(&budget) {
            assert_eq!(
                (decoded.width(), decoded.height()),
                (width, height),
                "{what}"
            );
            let samples = u64::from(width) * u64::from(height);
            assert_eq!(
                u64::try_from(decoded.samples().len()).expect("a length fits"),
                samples * u64::try_from(decoded.channels()).expect("channels fit"),
                "{what}"
            );
        }
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "{what}");
}

/// Every damage of the stream `name` decoded with `settings`.
fn damage_everywhere(name: &str, settings: &Settings) {
    let original = stream(name);
    for length in 0..original.len() {
        decode_damaged(
            &original[..length],
            settings,
            &format!("{name} cut at {length}"),
        );
    }
    for index in 0..original.len() {
        for value in [0x00, 0xFF, original[index] ^ 0x10] {
            let mut data = original.clone();
            data[index] = value;
            decode_damaged(
                &data,
                settings,
                &format!("{name} with {value:#04x} at {index}"),
            );
        }
    }
}

/// Verifies: REQ-PDF-25. Technique: fault-injection, exhaustive. Oracle: invariant.
/// (A codestream of three by five samples.)
#[test]
fn a_tiny_codestream_damaged_anywhere_decodes_within_its_invariants() {
    damage_everywhere("codestream_tiny", &Settings::default());
}

/// Verifies: REQ-PDF-25. Technique: fault-injection, exhaustive. Oracle: invariant.
/// (Precincts of one code-block each.)
#[test]
fn a_codestream_of_tiny_precincts_damaged_anywhere_decodes_within_its_invariants() {
    damage_everywhere("codestream_precincts_1x1", &Settings::default());
}

/// Verifies: REQ-PDF-25. Technique: fault-injection, exhaustive. Oracle: invariant.
/// (Two components at an offset, decoded reduced.)
#[test]
fn a_reduced_codestream_damaged_anywhere_decodes_within_its_invariants() {
    damage_everywhere(
        "wavelet_reduced_precinct_limited",
        &Settings {
            target_size: Some((4, 6)),
            ..Settings::default()
        },
    );
}

/// Verifies: REQ-PDF-25. Technique: fault-injection, exhaustive. Oracle: invariant.
/// (Tiny tiles whose packet headers are in PPT markers, with SOP and EPH
/// markers.)
#[test]
fn packet_headers_in_tile_parts_damaged_anywhere_decode_within_their_invariants() {
    damage_everywhere("packets_ppt_sop_eph_tiny_tiles", &Settings::default());
}

/// Verifies: REQ-PDF-25. Technique: fault-injection, exhaustive. Oracle: invariant.
/// (Layers cut short.)
#[test]
fn truncated_layers_damaged_anywhere_decode_within_their_invariants() {
    damage_everywhere("tile_parts_truncated_layers", &Settings::default());
}

/// Verifies: REQ-PDF-25. Technique: fault-injection, exhaustive. Oracle: invariant.
/// (A JP2 file with a palette, resolved and not.)
#[test]
fn a_jp2_file_with_a_palette_damaged_anywhere_decodes_within_its_invariants() {
    damage_everywhere("palette_small", &Settings::default());
    damage_everywhere(
        "palette_small",
        &Settings {
            resolve_palette_indices: false,
            ..Settings::default()
        },
    );
}

/// Verifies: REQ-PDF-25. Technique: fault-injection, exhaustive. Oracle: invariant.
/// (A JP2 file of sYCC subsampled both ways.)
#[test]
fn a_jp2_file_of_sycc_damaged_anywhere_decodes_within_its_invariants() {
    damage_everywhere("jp2_colr_sycc_420", &Settings::default());
}
