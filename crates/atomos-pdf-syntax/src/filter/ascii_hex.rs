// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::ascii_hex` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the decode into the budgeted output, one byte at a
// time, is atomos's own.

//! `ASCIIHexDecode` (ISO 32000-2 section 7.4.2).
//!
//! Each pair of hexadecimal digits, of either case, stands for one byte;
//! white-space between digits is ignored; `>` is the end of the data. An
//! odd final digit is read as if a `0` followed it. Any other byte breaks
//! the data: what was decoded before it stands.

use super::{Fault, Output};
use crate::trivia::is_white_space_character;

/// Decodes `data` into `output`.
pub(super) fn decode(data: &[u8], output: &mut Output) -> Result<(), Fault> {
    let mut high: Option<u8> = None;
    for &character in data {
        if character == b'>' {
            break;
        }
        if is_white_space_character(character) {
            continue;
        }
        let digit = decode_hex_digit(character).ok_or(Fault::Broken)?;
        match high.take() {
            None => high = Some(digit),
            Some(high) => output.push(high << 4 | digit)?,
        }
    }
    if let Some(high) = high {
        output.push(high << 4)?;
    }
    Ok(())
}

/// The value of one hexadecimal digit, of either case (the hexadecimal
/// strings of section 7.3.4.3 and the names of section 7.3.5 read theirs
/// with it too).
pub(crate) fn decode_hex_digit(character: u8) -> Option<u8> {
    match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'A'..=b'F' => Some(character - b'A' + 10),
        b'a'..=b'f' => Some(character - b'a' + 10),
        _ => None,
    }
}
