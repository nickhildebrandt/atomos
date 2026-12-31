// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The fuzz targets' ways into 7z's coders of the crate's own -- BCJ2 and
//! PPMd with 7z's range decoder -- past the headers' CRC-32s a whole
//! archive puts before them: behind the feature `harness`, which no program
//! enables (CONTRIBUTING §7, as RAR's harness). Each answers what it
//! decoded, so that a target can hold it to what it was asked.

use std::io::{self, Read};

use super::bcj2::Bcj2;
use super::ppmd::Ppmd;

/// BCJ2 over its four streams -- `main`, `call`, `jump` and the
/// range-coded `range` -- to `size` bytes: how many it handed on before
/// its end or a refusal, and the refusal.
#[must_use]
pub fn decode_bcj2(
    main: &[u8],
    call: &[u8],
    jump: &[u8],
    range: &[u8],
    size: u64,
) -> (u64, Option<io::Error>) {
    let streams: [Box<dyn Read + '_>; 4] = [
        Box::new(main),
        Box::new(call),
        Box::new(jump),
        Box::new(range),
    ];
    counted(Bcj2::new(streams, size))
}

/// PPMd variant H of the order `order` and `memory` bytes over `coded`,
/// with 7z's range decoder, to `size` bytes: how many it handed on before
/// its end or a refusal, and the refusal; nothing decoded for an order or a
/// memory outside 7-Zip's bounds.
#[must_use]
pub fn decode_ppmd(coded: &[u8], order: u8, memory: u32, size: u64) -> (u64, Option<io::Error>) {
    let mut properties = [order, 0, 0, 0, 0];
    properties[1..].copy_from_slice(&memory.to_le_bytes());
    let Some((order, memory)) = Ppmd::properties(&properties) else {
        return (0, None);
    };
    match Ppmd::new(Box::new(coded), order, memory, size) {
        Some(decoder) => counted(decoder),
        None => (0, None),
    }
}

/// How many bytes `decoder` hands on before its end or a refusal, and the
/// refusal.
fn counted(mut decoder: impl Read) -> (u64, Option<io::Error>) {
    let mut handed = 0_u64;
    let mut piece = [0_u8; 4096];
    loop {
        match decoder.read(&mut piece) {
            Ok(0) => return (handed, None),
            Ok(read) => handed += read as u64,
            Err(error) => return (handed, Some(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_bcj2, decode_ppmd};

    /// Verifies: REQ-SEC-12. Technique: partition (decoded whole, refused,
    /// properties no model takes). Oracle: specification (what each way in
    /// answers).
    #[test]
    fn each_way_in_answers_what_it_decoded_and_its_refusal() {
        // A range coder whose every bit is 0 leaves the main stream as it
        // is.
        assert_eq!(decode_bcj2(b"abc", &[], &[], &[0; 9], 3).0, 3);
        let (handed, refused) = decode_bcj2(b"abc", &[], &[], &[], 3);
        assert_eq!((handed, refused.is_some()), (0, true));
        assert!(matches!(decode_ppmd(&[0; 16], 1, 1 << 20, 4), (0, None)));
        assert!(matches!(decode_ppmd(&[0; 16], 6, 1024, 4), (0, None)));
        let (handed, refused) = decode_ppmd(&[1, 0, 0, 0, 0], 6, 1 << 20, 4);
        assert_eq!((handed, refused.is_some()), (0, true));
        // Zeros asked for more than they hold: refused where they end,
        // not decoded for ever.
        let (handed, refused) = decode_ppmd(&[0; 16], 6, 1 << 20, 1 << 20);
        assert!(handed < 1 << 20, "{handed} bytes of 16 zeros");
        assert!(
            refused.is_some_and(|error| atomos_error::said(&error).contains("ends before")),
            "refused where the zeros end"
        );
    }
}
