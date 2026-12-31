// SPDX-License-Identifier: Apache-2.0

//! The safe layer: any bytes round-tripped at any block size.

use proptest::prelude::*;

use super::{Compress, Decompress, Error, Step};

/// A compressor of blocks of `level` times 100 kB.
#[expect(
    clippy::disallowed_methods,
    reason = "the binding's own tests of its compressor: the owner table grants this file"
)]
fn compressor(level: u32) -> Result<Compress, Error> {
    Compress::new(level)
}

/// A decompressor, its allocations unbound.
#[expect(
    clippy::disallowed_methods,
    reason = "the binding's own tests of its decompressor: the owner table grants this file"
)]
fn decompressor() -> Decompress {
    Decompress::new(u64::MAX).expect("a decompressor")
}

/// What `compress` makes of `input`, handed in pieces of `piece` bytes and
/// finished, into room of `room` bytes a call.
fn compressed_whole(compress: &mut Compress, input: &[u8], piece: usize, room: usize) -> Vec<u8> {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let finish = rest.len() <= piece;
        let mut output = vec![0_u8; room];
        let step = compress.compress(&rest[..rest.len().min(piece)], &mut output, finish);
        out.extend_from_slice(&output[..step.written]);
        rest = &rest[step.read..];
        if step.ended.expect("compressed") {
            return out;
        }
    }
}

/// What `decompress` makes of `input`, into room of `room` bytes a call,
/// and the last step's end.
fn decompressed_whole(
    decompress: &mut Decompress,
    input: &[u8],
    room: usize,
) -> (Vec<u8>, Result<bool, Error>) {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let mut output = vec![0_u8; room];
        let Step {
            read,
            written,
            ended,
        } = decompress.decompress(rest, &mut output);
        out.extend_from_slice(&output[..written]);
        rest = &rest[read..];
        match ended {
            Ok(false) if read > 0 || written > 0 => {}
            ended => return (out, ended),
        }
    }
}

/// Verifies: BZ-1. Technique: boundary. Oracle: libbzip2's manual, 3.3.1
/// -- the block sizes 1 to 9 make a compressor, each stream's header
/// naming its own, and 0 and 10 are refused.
#[test]
fn a_compressor_is_made_at_each_block_size_libbzip2_has() {
    for level in 1..=9 {
        let mut compress = compressor(level).expect("a compressor");
        let stream = compressed_whole(&mut compress, b"", 1, 64);
        assert_eq!(stream[..4], *format!("BZh{level}").as_bytes());
    }
    for level in [0, 10, u32::MAX] {
        assert!(
            matches!(compressor(level), Err(Error::Refused(_))),
            "{level}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: BZ-4. Technique: property-based, any bytes at any block
    /// size in any piece and room. Oracle: the round trip -- what is
    /// compressed decompresses to the bytes it was, its stream ended.
    #[test]
    fn any_bytes_compressed_decompress_to_themselves(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
        level in 1_u32..=9,
        piece in 1_usize..512,
        room in 1_usize..512,
    ) {
        let stream = compressed_whole(&mut compressor(level).expect("a compressor"), &bytes, piece, room);
        let mut decompress = decompressor();
        prop_assert_eq!(decompressed_whole(&mut decompress, &stream, room), (bytes, Ok(true)));
    }
}
