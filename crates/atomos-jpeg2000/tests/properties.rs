// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Any bytes, and fixtures with bytes changed, read and decoded without
//! a panic, within the budget, and with every byte given back.

mod common;

use atomos_budget::{Budget, Limits, Resource};
use atomos_jpeg2000::{Image, Settings};
use proptest::prelude::*;

use common::stream;

/// The bytes a run may hold.
const BYTES: u64 = 16 << 20;

/// `data` read and decoded with `settings` on a budget of 16 MiB and
/// 2^16 units of work; asserts that it never held more than the budget's
/// bytes and gave all back.
fn decode_within_budget(data: &[u8], settings: &Settings) {
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: 1 << 16,
    });
    if let Ok(image) = Image::read(data, settings, &budget) {
        assert!(budget.drawn(Resource::Bytes) <= BYTES);
        let _width = image.width();
        if let Ok(decoded) = image.decode(&budget) {
            assert!(budget.drawn(Resource::Bytes) <= BYTES);
            let (width, height) = image.decoded_size();
            assert_eq!(
                decoded.samples().len(),
                usize::try_from(u64::from(width) * u64::from(height)).expect("fits")
                    * decoded.channels()
            );
        }
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// The fixtures the changed bytes start from: a codestream, a JP2 file
/// with a palette, one with packet headers in PPM markers and one with
/// every code-block style.
const FIXTURES: [&str; 4] = [
    "codestream_tiles_offset_many",
    "palette_cdef",
    "packets_ppm_sop_eph",
    "code_blocks_all_styles",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-25. Technique: property. Oracle: invariant.
    /// (Bytes after a codestream's or a JP2 file's signature.)
    #[test]
    fn any_bytes_decode_without_a_panic_within_the_budget(
        prefix in prop::sample::select(vec![
            &b"\xFF\x4F\xFF\x51"[..],
            &b"\x00\x00\x00\x0C\x6A\x50\x20\x20\x0D\x0A\x87\x0A"[..],
            &b""[..],
        ]),
        rest in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let mut data = prefix.to_vec();
        data.extend_from_slice(&rest);
        decode_within_budget(&data, &Settings::default());
    }

    /// Verifies: REQ-PDF-25. Technique: property. Oracle: invariant.
    /// (Up to eight bytes of a fixture changed, or the fixture cut, read
    /// with each setting.)
    #[test]
    fn changed_fixtures_decode_without_a_panic_within_the_budget(
        fixture in 0..FIXTURES.len(),
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        cut in prop::option::weighted(0.25, any::<prop::sample::Index>()),
        resolve_palette_indices in any::<bool>(),
        target_size in prop::option::of((0..200_u32, 0..200_u32)),
    ) {
        let mut data = stream(FIXTURES[fixture]);
        for (place, value) in changes {
            let index = place.index(data.len());
            data[index] = value;
        }
        if let Some(cut) = cut {
            data.truncate(cut.index(data.len()));
        }
        let settings = Settings { resolve_palette_indices, target_size };
        decode_within_budget(&data, &settings);
    }
}
