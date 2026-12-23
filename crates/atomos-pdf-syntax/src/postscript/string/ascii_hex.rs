// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `string::ascii_hex` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the decoding that cannot fail, its input checked when
// it was lexed, is atomos's own.

//! Hexadecimal strings (PostScript Language Reference, third edition,
//! section 3.2.4).
//!
//! ```text
//! hex = "<" (hex-digit | white-space)* ">"
//! ```
//!
//! Each pair of hexadecimal digits, of either case, is a byte; white
//! space between them is ignored, and a final digit without its pair is
//! read as if followed by `0`. Any other character is a `syntaxerror`,
//! which the lexer finds ([`value`] is its test), so that decoding here
//! cannot fail.

/// Decodes the digits of a hexadecimal string's body into `out`.
pub(crate) fn decode(body: &[u8], out: &mut Vec<u8>) {
    let mut digits = body.iter().copied().filter_map(value);
    while let Some(high) = digits.next() {
        let low = digits.next().unwrap_or(0);
        out.push(high << 4 | low);
    }
}

/// The value of the hexadecimal digit `byte`; none where it is no digit.
pub(crate) fn value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}
