// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SEC-12, REQ-SEC-13, REQ-SEC-14. Technique: property. Oracle: invariant.
//!
//! A stream compressed by LZW, as every reader of atomos decodes one --
//! the PDF engine's `LZWDecode` -- through `atomos-archive-decoder`, the one
//! LZW (CONTRIBUTING.md 7: every parser boundary). The first byte chooses
//! the parameters: its lowest bit the bit order, the next whether the width
//! grows early, the next two whether 256 clears and whether an end code
//! ends, the next three the widest code, 9 to 16 bits, and the highest
//! whether data with an end code may stop without it; the second byte the
//! bound of what it decodes to, the third the pieces it is read in -- each
//! apart, so that every bound meets every piece; the rest is the stream.
//! The decoder's memory is 16 MiB. What is checked, and nothing more:
//!
//! - read whole, the stream is all it decodes to within the bound, or
//!   refused -- never a panic, never more than the bound;
//! - read in pieces, no more than the bound is handed on, and what was
//!   handed on is counted; where the whole reading took all of it, the
//!   pieces are those bytes; where it refused the stream, so do the
//!   pieces, at the same bound where it was the bound -- never a part
//!   handed on as all; where only the whole reading found bytes after the
//!   stream's end, the pieces end where the stream does.
//!
//! Checksums: none.

use std::io::Read as _;

use atomos_archive_decoder::{BitOrder, Bounds, Decoder, EndOfData, Error, Format, Lzw, decode};

fn exercise(data: &[u8]) {
    let Some((header, stream)) = data.split_first_chunk::<3>() else {
        return;
    };
    // A bound of 0 to 63 * 63 * 256 bytes, just under 1 MiB, in steps that
    // reach both its ends.
    let limit = u64::from(header[1] >> 2) * u64::from(header[1] >> 2) * 256;
    let bounds = Bounds {
        expanded_bytes: limit,
        memory_bytes: 16 << 20,
    };
    // Pieces of 1 to 15,556 bytes, and at least a 65,536th of the bound, so
    // that a run stays a run.
    let fewest = usize::try_from(limit >> 16).unwrap_or(usize::MAX) + 1;
    let piece = (1 + usize::from(header[2]) * 61).max(fewest);
    let order = if header[0] & 1 == 0 {
        BitOrder::MostSignificantFirst
    } else {
        BitOrder::LeastSignificantFirst
    };
    let end = match (header[0] & 8 != 0, header[0] & 0x80 != 0) {
        (false, _) => EndOfData::InputEnd,
        (true, false) => EndOfData::EndCode,
        (true, true) => EndOfData::EndCodeOrInputEnd,
    };
    let widest = 9 + (header[0] >> 4) % 8;
    let Some(parameters) = Lzw::new(order, header[0] & 2 != 0, header[0] & 4 != 0, end, widest)
    else {
        return;
    };
    checked(parameters, "LZW", bounds, piece, stream);
}

/// `stream`, in the format `format` called `name`, read whole and in
/// pieces of `piece` bytes within `bounds`, and the two readings held to
/// each other.
fn checked<F: Format>(format: F, name: &str, bounds: Bounds, piece: usize, stream: &[u8]) {
    let limit = bounds.expanded_bytes;
    let whole = decode(format, stream, bounds);
    if let Ok(out) = &whole {
        assert!(out.len() as u64 <= limit, "{name}: past the bound");
    }
    let mut decoder = Decoder::new(format, stream, bounds);
    let mut handed = Vec::new();
    let mut buffer = vec![0_u8; piece];
    let ended = loop {
        match decoder.read(&mut buffer) {
            Ok(0) => break None,
            Ok(read) => handed.extend_from_slice(&buffer[..read]),
            Err(error) => break Some(Error::of(&error).cloned().expect("a refusal")),
        }
    };
    assert!(
        handed.len() as u64 <= limit,
        "{name}: handed past the bound"
    );
    assert_eq!(handed.len() as u64, decoder.expanded());
    match whole {
        Ok(out) => assert!(ended.is_none() && handed == out, "{name}: pieces differ"),
        Err(Error::Expanded { limit: said, .. }) => {
            assert_eq!(said, limit);
            assert!(
                matches!(ended, Some(Error::Expanded { limit: said, .. }) if said == limit),
                "{name}: {ended:?}"
            );
        }
        Err(Error::Trailing { .. }) => assert!(ended.is_none(), "{name}: {ended:?}"),
        Err(refused) => assert!(ended.is_some(), "{name}: {refused:?}, but not in pieces"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
