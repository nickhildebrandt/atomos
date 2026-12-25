// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SEC-12, REQ-SEC-13, REQ-SEC-14. Technique: property. Oracle: invariant.
//!
//! A stream compressed by deflate -- gzip of any number of members, zlib or
//! raw deflate, as every reader of atomos decodes one: through `atomos-
//! archive-decoder` (CONTRIBUTING.md 7: every parser boundary).
//! The first byte chooses the framing (its value modulo 3), the second
//! the bound of what it decodes to, the third the pieces it is read in --
//! each apart, so that every bound meets every piece; the rest is the
//! stream. The decoder's memory is 16 MiB, so that a run stays a run. What
//! is checked, and nothing more:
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
//! Checksums: the CRC32 and the length that end each gzip member and the
//! CRC16 of a gzip header that flags one, which flate2 checks; the Adler-32
//! that ends a zlib stream, which zlib checks. Raw deflate carries none.

use std::io::Read as _;

use atomos_archive_decoder::{Bounds, Decoder, Deflate, Error, Format, Gzip, Zlib, decode};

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
    match header[0] % 3 {
        0 => checked(Gzip, "gzip", bounds, piece, stream),
        1 => checked(Zlib, "zlib", bounds, piece, stream),
        _ => checked(Deflate, "deflate", bounds, piece, stream),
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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("decode_deflate: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
