// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: no upstream counterpart (hayro-jbig2 has no property
// tests).

//! Properties over any bytes and over damaged streams: the decode never
//! panics, never draws past its budget, and gives every byte back.

mod common;

use atomos_budget::{Budget, Limits, Resource};
use atomos_jbig2::{File, Globals, Page};
use proptest::prelude::*;

use common::stream;

/// The limits every case is held to: 4 MiB and 2^16 units of work.
const LIMITS: Limits = Limits {
    bytes: 1 << 22,
    work: 1 << 16,
};

/// Streams of every kind of segment, to damage.
const STREAMS: [&str; 12] = [
    "generic_template0",
    "generic_mmr",
    "generic_template0_ext_custom_at_tpgdon",
    "refine_template0_tpgron",
    "symbol_aggregate_then_refine",
    "symbol_huffman_refine_text_refine",
    "text_refine",
    "huffman_custom_tables",
    "halftone_10_bitplanes_mmr",
    "halftone_rotated_grid_skip",
    "page_striped_unknown_height",
    "file_random_access",
];

/// Reads `data` as a file, decoding every page, as an embedded page with
/// it as its globals too, and checks the budget's invariants after each.
fn decode_everything(data: &[u8]) {
    let budget = Budget::new(LIMITS);
    if let Ok(file) = File::read(data, &budget) {
        for page in file.pages() {
            let _ = page.decode(&budget);
            let _ = page.decode_at_size(page.width().min(64), 33, &budget);
        }
    }
    check(&budget);

    let budget = Budget::new(LIMITS);
    let globals = Globals::read(data, &budget).ok();
    if let Ok(page) = Page::embedded(data, globals.as_ref(), &budget) {
        let _ = page.decode(&budget);
    }
    drop(globals);
    check(&budget);
}

/// Every byte given back, and no more work spent than the limit.
fn check(budget: &Budget) {
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
    assert!(
        budget.drawn(Resource::Work) <= LIMITS.work,
        "the work within its limit"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-25. Technique: property. Oracle: invariant.
    /// (Any bytes, read as a file, as an embedded page and as globals: no
    /// panic, within 4 MiB and 2^16 units, every byte given back.)
    #[test]
    fn any_bytes_decode_within_their_budget(
        data in prop::collection::vec(any::<u8>(), 0..2_048),
        file in any::<bool>(),
    ) {
        let mut bytes = Vec::new();
        if file {
            bytes.extend_from_slice(&[0x97, 0x4A, 0x42, 0x32, 0x0D, 0x0A, 0x1A, 0x0A, 0x01]);
        }
        bytes.extend_from_slice(&data);
        decode_everything(&bytes);
    }

    /// Verifies: REQ-PDF-25. Technique: property, fault-injection.
    /// Oracle: invariant. (A stream of every kind of segment with up to
    /// eight bytes replaced and its end cut anywhere: no panic, within
    /// the budget, every byte given back.)
    #[test]
    fn any_damaged_stream_decodes_within_its_budget(
        index in 0..STREAMS.len(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        cut in any::<prop::sample::Index>(),
    ) {
        let mut data = stream(STREAMS[index]);
        for (position, byte) in edits {
            let position = position.index(data.len());
            data[position] = byte;
        }
        data.truncate(cut.index(data.len() + 1));
        decode_everything(&data);
    }
}
