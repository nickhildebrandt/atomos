// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::run_length` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the decode into the budgeted output, run by run, and
// the reading of a truncated run are atomos's own.

//! `RunLengthDecode` (ISO 32000-2 section 7.4.5).
//!
//! The data is a sequence of runs, each starting with a length byte: a
//! length `n` from 0 to 127 is followed by `n + 1` bytes copied as they
//! are; a length from 129 to 255 is followed by one byte repeated
//! `257 - n` times; 128 is the end of the data.
//!
//! Data that ends without the 128, or inside a run, ends where it ends:
//! the bytes of a cut literal run that are there are copied, a repeat run
//! without its byte adds nothing (as `PDFBox` reads it, PDFBOX-3990). Every
//! byte sequence is a valid encoding up to its end, so this filter never
//! breaks.

use super::{Fault, Output};

/// The length byte that ends the data.
const END: u8 = 128;

/// Decodes `data` into `output`.
pub(super) fn decode(data: &[u8], output: &mut Output) -> Result<(), Fault> {
    let mut rest = data;
    while let Some((&length, after)) = rest.split_first() {
        rest = match length {
            END => break,
            0..END => {
                let (literal, after) = after
                    .split_at_checked(usize::from(length) + 1)
                    .unwrap_or((after, &[]));
                output.extend(literal)?;
                after
            }
            _ => {
                let Some((&byte, after)) = after.split_first() else {
                    break;
                };
                output.fill(byte, 257 - usize::from(length))?;
                after
            }
        };
    }
    Ok(())
}
