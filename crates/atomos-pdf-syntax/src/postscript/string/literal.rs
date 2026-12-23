// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `string::literal` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the decoding that cannot fail is atomos's own. It
// shares its rules with the literal strings of PDF (ISO 32000-2 section
// 7.3.4.2), which `object::string` reads.

//! Literal strings (PostScript Language Reference, third edition, section
//! 3.2.4).
//!
//! ```text
//! literal = "(" (byte | "\" escape | "(" literal-body ")")* ")"
//! escape  = "n" | "r" | "t" | "b" | "f" | "\" | "(" | ")"
//!         | octal octal? octal? | end-of-line | any other byte
//! ```
//!
//! Parentheses inside the string balance, or are escaped. The escapes
//! `\n`, `\r`, `\t`, `\b` and `\f` give line feed, carriage return, tab,
//! backspace and form feed; `\\`, `\(` and `\)` the character itself; one
//! to three octal digits the byte of that value, its overflow past 255
//! ignored; a backslash before an end of line (LF, CR or CR LF) continues
//! the line and gives nothing; before any other byte, the backslash is
//! ignored. An end of line not escaped -- LF, CR or CR LF -- is one line
//! feed. Every body the lexer delimits decodes: there is no error here.

use std::iter::Peekable;

/// Decodes a literal string's body, without its outer parentheses, into
/// `out`.
pub(crate) fn decode(body: &[u8], out: &mut Vec<u8>) {
    let mut bytes = body.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => escape(&mut bytes, out),
            b'\r' => {
                bytes.next_if_eq(&b'\n');
                out.push(b'\n');
            }
            other => out.push(other),
        }
    }
}

/// Decodes the escape after a backslash.
fn escape(bytes: &mut Peekable<impl Iterator<Item = u8>>, out: &mut Vec<u8>) {
    match bytes.next() {
        Some(b'n') => out.push(b'\n'),
        Some(b'r') => out.push(b'\r'),
        Some(b't') => out.push(b'\t'),
        Some(b'b') => out.push(0x08),
        Some(b'f') => out.push(0x0c),
        Some(digit @ b'0'..=b'7') => {
            let mut code = digit - b'0';
            for _ in 0..2 {
                let Some(digit) = bytes.next_if(|byte| matches!(byte, b'0'..=b'7')) else {
                    break;
                };
                code = code.wrapping_mul(8).wrapping_add(digit - b'0');
            }
            out.push(code);
        }
        Some(b'\r') => {
            bytes.next_if_eq(&b'\n');
        }
        // A continued line gives nothing; so does a backslash that ends
        // the body, which the lexer never delimits (it takes the byte
        // after every backslash) but which decodes all the same.
        Some(b'\n') | None => {}
        // `\\`, `\(`, `\)`, and the backslash ignored before any other
        // byte.
        Some(other) => out.push(other),
    }
}
