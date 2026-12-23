// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::ascii_85` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the decode into the budgeted output, group by group,
// and the refusal of `z` inside a group are atomos's own.

//! `ASCII85Decode` (ISO 32000-2 section 7.4.3).
//!
//! Each group of five characters `!` to `u` is a number in base 85, the
//! character's code less 33 being its digit, which stands for four bytes,
//! most significant first; `z` alone stands for four zero bytes; white-space
//! is ignored; `~>` is the end of the data. A final group of `n` characters
//! (2 to 4) is read as if `u` filled it to five, and stands for its first
//! `n - 1` bytes.
//!
//! What the specification calls an error breaks the data, and what was
//! decoded before it stands: a character outside those ranges, a group
//! worth more than `2^32 - 1`, a final group of one character, and a `z`
//! inside a group (as `MuPDF` refuses it). A missing `~>`, or a `~` without
//! its `>`, ends the data where it ends, as `PDFBox` reads it (PDFBOX-5910).

use super::{Fault, Output};
use crate::trivia::is_white_space_character;

/// The digits of a whole group; at most 85^5 - 1, which a `u64` holds
/// and four bytes hold only up to `2^32 - 1`.
const GROUP: usize = 5;

/// Decodes `data` into `output`.
pub(super) fn decode(data: &[u8], output: &mut Output) -> Result<(), Fault> {
    let mut value: u64 = 0;
    let mut filled = 0;
    for &character in data {
        match character {
            b'!'..=b'u' => {
                value = value * 85 + u64::from(character - b'!');
                filled += 1;
                if filled == GROUP {
                    write_group(value, filled, output)?;
                    value = 0;
                    filled = 0;
                }
            }
            b'z' if filled == 0 => output.extend(&[0; 4])?,
            b'~' => break,
            _ if is_white_space_character(character) => {}
            _ => return Err(Fault::Broken),
        }
    }
    write_group(value, filled, output)
}

/// Writes the bytes a group of `filled` digits worth `value` stands for,
/// the missing digits read as the highest (`u`).
fn write_group(mut value: u64, filled: usize, output: &mut Output) -> Result<(), Fault> {
    let count = match filled {
        0 => return Ok(()),
        1 => return Err(Fault::Broken),
        _ => filled - 1,
    };
    for _ in filled..GROUP {
        value = value * 85 + 84;
    }
    let bytes = u32::try_from(value)
        .map_err(|_| Fault::Broken)?
        .to_be_bytes();
    output.extend(bytes.get(..count).unwrap_or_default())?;
    Ok(())
}
