// SPDX-License-Identifier: Apache-2.0

//! Every raw DEFLATE stream the encoder writes, at every level, is read
//! back whole by the one bounded decoder, `atomos-archive-decoder`: the
//! pair a format that frames its own streams writes and reads by -- the
//! icon pack's pictures (decision 0393).

use std::io::Write;

use atomos_archive_decoder::{Bounds, Deflate, decode};
use atomos_archive_encoder::{Encoder, Encoding};
use proptest::prelude::{any, prop_assert_eq, proptest};

/// DEFLATE's window: the least a raw stream's decoder takes.
const WINDOW: u64 = 32 << 10;

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-14. Technique: property, any bytes in any number
    /// of pieces at any level. Oracle: round trip through the decoder,
    /// bounded at exactly the bytes written.
    #[test]
    fn any_bytes_deflated_at_any_level_are_inflated_back_by_the_decoder(
        bytes in proptest::collection::vec(any::<u8>(), 0..8192),
        level in 0_u32..=9,
        cut in any::<usize>(),
    ) {
        let mut encoder = Encoder::new(Encoding::Deflate(level), Vec::new()).expect("an encoder");
        let (first, second) = bytes.split_at(cut % (bytes.len() + 1));
        encoder.write_all(first).expect("written");
        encoder.write_all(second).expect("written");
        let stream = encoder.finish().expect("finished");
        let bounds = Bounds {
            expanded_bytes: u64::try_from(bytes.len()).expect("small"),
            memory_bytes: WINDOW,
        };
        prop_assert_eq!(decode(Deflate, &stream, bounds).expect("inflated"), bytes);
    }
}
