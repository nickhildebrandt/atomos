// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `trivia` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the classes written as the clause's lists rather than lookup tables, and
// the delimiter class named, are atomos's own.

//! The three classes of byte of ISO 32000-2 section 7.2.3.
//!
//! The syntax of PDF sorts every byte into one of three classes. The six
//! white-space characters (NUL, HT, LF, FF, CR and SP; Table 1) separate
//! tokens and are otherwise insignificant, except that CR, LF and the pair
//! CR LF each mark the end of a line (section 7.2.3). The ten delimiters
//! `( ) < > [ ] { } / %` (Table 2) open or close the tokens they belong to
//! -- strings, dictionaries, arrays, names and comments -- and so end any
//! token before them. Every other byte is a regular character: a run of
//! them is one token, a keyword, a number or the body of a name. A token
//! of regular characters therefore ends at the first byte that is not
//! regular, or at the end of the data.

/// Whether `byte` is one of the six white-space characters of Table 1.
pub(crate) fn is_white_space_character(byte: u8) -> bool {
    matches!(byte, 0x00 | 0x09 | 0x0a | 0x0c | 0x0d | 0x20)
}

/// Whether `byte` is one of the ten delimiters of Table 2.
pub(crate) fn is_delimiter_character(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

/// Whether `byte` is a regular character: neither white space nor a
/// delimiter.
pub(crate) fn is_regular_character(byte: u8) -> bool {
    !is_white_space_character(byte) && !is_delimiter_character(byte)
}

/// Whether `byte` begins or is an end-of-line marker (CR or LF).
pub(crate) fn is_end_of_line_character(byte: u8) -> bool {
    matches!(byte, 0x0a | 0x0d)
}
