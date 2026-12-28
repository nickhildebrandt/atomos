// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/filter/lzw_flate.rs`; the
//! inflation on `flate2` in steps into the budgeted output is atomos's own.
//!
//! `FlateDecode` (ISO 32000-2 section 7.4.4) on the workspace's `flate2`,
//! over the system's C zlib (decision 0039), until M22.198 chooses the
//! workspace's one inflater (decision 0254).
//!
//! The zlib wrapper (RFC 1950) is read here and the deflate data (RFC
//! 1951) inflated raw, so that a stream whose header is missing or wrong --
//! writers produce both -- still inflates, and a missing or wrong Adler-32
//! trailer is not read. Inflation runs in steps into the budgeted
//! [`Output`]: each step makes room first and lets zlib fill no more than
//! the room, so a stream that would inflate past its budget stops at the
//! budget with what it inflated. A stream that inflates to exactly its
//! budget is inflated whole: where the budget refuses more room, zlib is
//! given none, and may still find the end of the data.
//!
//! Some writers refer back to data before the stream's start; zlib refuses
//! those references, and a second pass inflates with a window of zeros as
//! its preset dictionary, which reads them as zeros, as other readers do.
//! The second pass reads the same bytes as the first up to the first such
//! reference, so it replaces the first's output; data broken otherwise
//! breaks the second pass at the same place.
//!
//! Data that ends before its last block keeps what it inflated, and breaks
//! the data, so that the cut is said.

use flate2::{Decompress, FlushDecompress, Status};

use super::{Fault, Output};

/// Deflate's window (RFC 1951 section 2), all zeros: the preset
/// dictionary of the second pass.
static ZERO_WINDOW: [u8; 32 * 1024] = [0; 32 * 1024];

/// How an inflation that broke no rule ended.
enum End {
    /// At the end of the last block.
    Complete,
    /// Where the data ended, before its last block.
    Cut,
}

/// Inflates `data` into `output`.
pub(super) fn decode(data: &[u8], output: &mut Output) -> Result<(), Fault> {
    let body = zlib_body(data).unwrap_or(data);
    let start = output.len();
    let ended = match inflate(body, output, None) {
        Err(Fault::Broken) => {
            output.truncate(start);
            inflate(body, output, Some(&ZERO_WINDOW))
        }
        ended => ended,
    };
    match ended? {
        End::Complete => Ok(()),
        End::Cut => Err(Fault::Broken),
    }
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

/// Inflates raw deflate `data` into `output`, with `window` as its preset
/// dictionary.
fn inflate(mut data: &[u8], output: &mut Output, window: Option<&[u8]>) -> Result<End, Fault> {
    let mut inflater = Decompress::new(false);
    if let Some(window) = window {
        inflater.set_dictionary(window).map_err(|_| Fault::Broken)?;
    }
    loop {
        // A refused room still gives zlib its turn, with no room.
        let room = output.make_room(1);
        let before_in = inflater.total_in();
        let before_out = inflater.total_out();
        let status = inflater
            .decompress_vec(data, output.vec_with_room(), FlushDecompress::None)
            .map_err(|_| Fault::Broken)?;
        let consumed = usize::try_from(inflater.total_in() - before_in).unwrap_or(usize::MAX);
        let produced = inflater.total_out() - before_out;
        data = data.get(consumed..).unwrap_or_default();
        if status == Status::StreamEnd {
            return Ok(End::Complete);
        }
        room?;
        if consumed == 0 && produced == 0 {
            return Ok(End::Cut);
        }
    }
}
