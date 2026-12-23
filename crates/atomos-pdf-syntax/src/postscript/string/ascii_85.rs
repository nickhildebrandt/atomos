// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `string::ascii_85` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the one walk that both checks a body when it is lexed
// and decodes it, in 64-bit arithmetic that cannot overflow, is atomos's
// own.

//! ASCII base-85 strings (PostScript Language Reference, third edition,
//! section 3.2.4, in the encoding of the `ASCII85Decode` filter, which
//! ISO 32000-2 section 7.4.3 gives for PDF).
//!
//! ```text
//! ascii85 = "<~" (digit85 | "z" | white-space)* "~>"
//! digit85 = "!" .. "u"
//! ```
//!
//! Five digits, each its character's code less 33, are a number in base
//! 85 that is written as four bytes, most significant first; `z` between
//! groups stands for four zero bytes. A final group of n digits, two to
//! four, is padded with `u` and gives its first n - 1 bytes. A body is
//! well formed when it holds no other character, no `z` inside a group,
//! no group above 2^32 - 1 and no final group of a single digit; the
//! lexer refuses any other ([`Error::Malformed`]).
//!
//! [`Error::Malformed`]: crate::postscript::Error::Malformed

use crate::postscript::reader::is_white_space;

/// The digit `u`, with which a final group is padded.
const PADDING: u64 = 84;

/// Decodes `body` into `emit`, a byte at a time, and says whether it is
/// well formed. A body that is not still decodes in full: a character
/// outside the alphabet is passed over, a group's value is taken modulo
/// 2^32, and a final group of a single digit gives no byte.
pub(crate) fn decode(body: &[u8], emit: &mut dyn FnMut(u8)) -> bool {
    let mut well_formed = true;
    let mut value = 0_u64;
    let mut digits = 0_usize;
    for byte in body.iter().copied().filter(|&byte| !is_white_space(byte)) {
        match byte {
            b'!'..=b'u' => {
                value = value * 85 + u64::from(byte - b'!');
                digits += 1;
                if digits == 5 {
                    well_formed &= flush(value, digits, emit);
                    value = 0;
                    digits = 0;
                }
            }
            b'z' if digits == 0 => (0..4).for_each(|_| emit(0)),
            // A character outside the alphabet, or a `z` inside a group.
            _ => well_formed = false,
        }
    }
    if digits > 0 {
        for _ in digits..5 {
            value = value * 85 + PADDING;
        }
        well_formed &= flush(value, digits, emit);
    }
    well_formed
}

/// Emits the first `digits - 1` bytes of a group's `value` and says
/// whether the group is well formed: more than one digit, and within 32
/// bits.
fn flush(value: u64, digits: usize, emit: &mut dyn FnMut(u8)) -> bool {
    let [_, _, _, _, bytes @ ..] = value.to_be_bytes();
    bytes
        .into_iter()
        .take(digits.saturating_sub(1))
        .for_each(&mut *emit);
    digits > 1 && u32::try_from(value).is_ok()
}
