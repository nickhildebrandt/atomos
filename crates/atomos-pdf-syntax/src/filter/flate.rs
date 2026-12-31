// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/filter/lzw_flate.rs`; the
//! inflation on `atomos-archive-decoder` in steps into the budgeted output
//! is atomos's own.
//!
//! `FlateDecode` (ISO 32000-2 section 7.4.4) on `atomos-archive-decoder`'s
//! inflater, zlib (decision 0039 as amended by decision 0300), the one
//! decoder of every compressed stream of atomos (C-TECHNOLOGIES-1, decision
//! 0254).
//!
//! The zlib wrapper (RFC 1950) is read here and the deflate data (RFC
//! 1951) inflated raw, so that a stream whose header is missing or wrong --
//! writers produce both -- still inflates, and a missing or wrong Adler-32
//! trailer is not read. The inflation writes into the budgeted [`Output`]
//! as every filter of compressed data does ([`drain`]): a stream that
//! would inflate past its budget stops at the budget with what it
//! inflated, and one that inflates to exactly its budget is inflated
//! whole.
//!
//! Some writers refer back to data before the stream's start; zlib refuses
//! those references, and a second pass inflates with a window of zeros as
//! its preset dictionary (the decoder's [`DeflateZeroDictionary`]), which
//! reads them as zeros, as other readers do. The second pass reads the
//! same bytes as the first up to the first such reference, so it replaces
//! the first's output; data broken otherwise breaks the second pass at the
//! same place.
//!
//! Data that ends before its last block keeps what it inflated, and breaks
//! the data, so that the cut is said; it is not inflated a second time.

use std::io;

use atomos_archive_decoder::{Bounds, DEFLATE_MEMORY, Decoder, DeflateZeroDictionary, Error};
use atomos_archive_methods::Deflate;

use super::compressed::drain;
use super::{Fault, Output};

/// The bounds of an inflation: the memory the inflater takes, deflate's
/// window of 32 KiB (RFC 1951 section 2), which no stream raises, and the
/// inflater's state -- the least the decoder begins an inflater with
/// ([`DEFLATE_MEMORY`]); what the stream expands to is the budgeted
/// output's to bound.
const BOUNDS: Bounds = Bounds {
    expanded_bytes: u64::MAX,
    memory_bytes: DEFLATE_MEMORY,
};

/// Inflates `data` into `output`.
pub(super) fn decode(data: &[u8], output: &mut Output) -> Result<(), Fault> {
    let body = zlib_body(data).unwrap_or(data);
    let start = output.len();
    let mut first = Decoder::new(Deflate::default(), body, BOUNDS);
    match drain(&mut first, output) {
        Err(Fault::Broken) if !cut(&first) => {
            output.truncate(start);
            drain(
                &mut Decoder::new(DeflateZeroDictionary, body, BOUNDS),
                output,
            )
        }
        drained => drained,
    }
}

/// Whether `decoder` stopped because its data ended before its last block.
fn cut(decoder: &Decoder<'_>) -> bool {
    matches!(
        decoder.refused(),
        Some(Error::Damaged { why, .. }) if why.kind() == io::ErrorKind::UnexpectedEof
    )
}

/// The deflate data of a zlib stream, when `data` starts with a valid
/// zlib header without a preset dictionary (RFC 1950 section 2.2).
fn zlib_body(data: &[u8]) -> Option<&[u8]> {
    let [cmf, flg, body @ ..] = data else {
        return None;
    };
    let header = u16::from(*cmf) << 8 | u16::from(*flg);
    ((cmf & 0x0f) == 0x08 && header.is_multiple_of(31) && (flg & 0x20) == 0).then_some(body)
}
