// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SEC-12, REQ-SEC-13, REQ-SEC-14, REQ-SEC-257. Technique: property. Oracle: invariant.
//!
//! A stream compressed by Zstandard -- any number of frames, skippable ones
//! among them, as every reader of atomos decodes one: through `atomos-
//! archive-decoder` (CONTRIBUTING.md 7: every parser boundary).
//! The first byte is the format's, and chooses nothing here; the second
//! the bound of what it decodes to, the third the pieces it is read in --
//! each apart, so that every bound meets every piece; the rest is the
//! stream. The decoder's memory is 16 MiB, so that a run stays a run. What
//! is checked, and nothing more:
//!
//! - read whole, the stream is all it decodes to within the bound, or
//!   refused -- never a panic, never more than the bound;
//! - read in pieces, no more than the bound is handed on, and what was
//!   handed on is counted; where the whole reading took all of it, the
//!   pieces are those bytes; where it refused the stream, the pieces refuse
//!   it for the same reason -- the bound, the memory a frame names, or its
//!   bytes -- never a part handed on as all: one frame, one answer, its
//!   window and its content size held where it begins and ends, whatever
//!   the room it is read into;
//! - taken as one block of a squashfs image or a pack's run of the bound's
//!   length (`zstd_block`), the stream is decoded only where it is one frame
//!   of a single segment naming that length with nothing after it, and then
//!   to exactly that length and to what reading it whole gives.
//!
//! Checksums: the content checksum that ends a Zstandard frame that flags
//! one, the low 32 bits of the XXH64 of what the frame decodes to, which
//! libzstd checks.

use std::io::Read as _;
use std::mem::discriminant;

use atomos_archive_decoder::{Bounds, Decoder, Error, Format, PRESET_MEMORY, decode, zstd_block};
use atomos_archive_methods::Zstd;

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
    checked(Zstd::default(), "Zstandard", bounds, piece, stream);
    if let Ok(block) = zstd_block(stream, limit) {
        assert_eq!(block.len() as u64, limit, "a block is not its length");
        let whole = Bounds {
            expanded_bytes: limit,
            memory_bytes: PRESET_MEMORY,
        };
        assert_eq!(
            decode(Zstd::default(), stream, whole).ok().as_ref(),
            Some(&block),
            "a block is not what its stream decodes to"
        );
    }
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
    match (&whole, &ended) {
        (Ok(out), None) => assert!(handed == *out, "{name}: pieces differ"),
        (Err(said), Some(refused)) => assert_eq!(
            discriminant(said),
            discriminant(refused),
            "{name}: {said:?} whole, {refused:?} in pieces"
        ),
        _ => panic!("{name}: {whole:?} whole, {ended:?} in pieces"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
