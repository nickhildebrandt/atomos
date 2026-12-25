// SPDX-License-Identifier: Apache-2.0
//
// From hayro-cmap's `parse.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the lexing by atomos-pdf-syntax's PostScript lexer, a `usecmap` resolved
// among the predefined `CMap`s alone, and a `bfrange` array that keeps what
// it maps when it is shorter or longer than its range are atomos's own.

//! A `CMap` read from the text of its PostScript program (Adobe's
//! technical note 5014, sections 8 and 9; ISO 32000-2 section 9.10.3 for
//! a `ToUnicode` map).
//!
//! The program is lexed, never run. The reader looks at each token once:
//! a literal name it knows (`/Registry`, `/Ordering`, `/Supplement`,
//! `/CMapName`, `/WMode`) takes the token after it as its value, and an
//! operator that opens a section (`begincodespacerange`, `begincidrange`,
//! `begincidchar`, `beginnotdefrange`, `beginnotdefchar`, `beginbfchar`,
//! `beginbfrange`) reads the section's entries up to the operator that
//! closes it; `usecmap` takes the name before it. Everything else --
//! `findresource`, `dict`, `begin`, `def`, the count before a section --
//! is passed over. A token that cannot be lexed, or an entry of a section
//! that is not what the section holds, refuses the whole `CMap`, as
//! upstream refuses it: a half-read map would give wrong CIDs silently.

use std::sync::Arc;

use atomos_pdf_syntax::postscript::{Lexer, Number, Token};

use crate::cmap::{
    BfRange, CMap, CMapName, CharacterCollection, CidFamily, CidRange, CodespaceRange, Error,
    Metadata, PartitionedRanges, Range, WritingMode,
};

/// The `CMap` written in `data`. With `supplied_base`, it extends that one
/// and its own `usecmap` is passed over; without it, `resolve` is asked
/// for the `CMap` a `usecmap` names, and a name it does not know leaves
/// the `CMap` without a base.
pub(super) fn read(
    data: &[u8],
    supplied_base: Option<Arc<CMap>>,
    resolve: &dyn Fn(CMapName<'_>) -> Option<Arc<CMap>>,
) -> Result<CMap, Error> {
    let mut lexer = Lexer::new(data);
    let mut buffer = Vec::new();
    let mut cmap = CMap::empty();
    let mut registry = None;
    let mut ordering = None;
    let mut supplement = None;
    let mut name = None;
    let mut writing_mode = None;
    let mut previous: Option<Token<'_>> = None;

    // A lexer error refuses the program; its end ends the loop.
    while let Some(token) = lexer.read().map_err(Error::Lexed)? {
        let before = previous.replace(token);
        let Token::Name(word) = token else {
            continue;
        };
        if word.is_literal() {
            match word.as_bytes() {
                // Some writers give the registry and the ordering as
                // names instead of strings.
                b"Registry" => registry = read_string_or_name(&mut lexer),
                b"Ordering" => ordering = read_string_or_name(&mut lexer),
                b"Supplement" => {
                    supplement = read_integer(&mut lexer);
                }
                b"CMapName" => {
                    name = match lexer.read().map_err(Error::Lexed)? {
                        Some(Token::Name(value)) => Some(value.as_bytes().to_vec()),
                        _ => None,
                    };
                }
                b"WMode" => writing_mode = read_writing_mode(&mut lexer),
                _ => {}
            }
            continue;
        }
        match word.as_bytes() {
            b"begincodespacerange" => {
                read_codespace_ranges(&mut lexer, &mut cmap.codespace_ranges, &mut buffer)
                    .ok_or(Error::Section("begincodespacerange"))?;
            }
            b"begincidrange" => {
                read_ranges(
                    &mut lexer,
                    &mut cmap.cid_ranges,
                    &mut buffer,
                    b"endcidrange",
                )
                .ok_or(Error::Section("begincidrange"))?;
            }
            b"begincidchar" => {
                read_chars(&mut lexer, &mut cmap.cid_ranges, &mut buffer, b"endcidchar")
                    .ok_or(Error::Section("begincidchar"))?;
            }
            b"beginnotdefrange" => {
                read_ranges(
                    &mut lexer,
                    &mut cmap.notdef_ranges,
                    &mut buffer,
                    b"endnotdefrange",
                )
                .ok_or(Error::Section("beginnotdefrange"))?;
            }
            b"beginnotdefchar" => {
                read_chars(
                    &mut lexer,
                    &mut cmap.notdef_ranges,
                    &mut buffer,
                    b"endnotdefchar",
                )
                .ok_or(Error::Section("beginnotdefchar"))?;
            }
            b"beginbfchar" => read_bf_chars(&mut lexer, &mut cmap.bf_entries, &mut buffer)
                .ok_or(Error::Section("beginbfchar"))?,
            b"beginbfrange" => read_bf_ranges(&mut lexer, &mut cmap.bf_entries, &mut buffer)
                .ok_or(Error::Section("beginbfrange"))?,
            b"usecmap" => {
                let Some(Token::Name(operand)) = before else {
                    return Err(Error::UseCMap);
                };
                if !operand.is_literal() {
                    return Err(Error::UseCMap);
                }
                if supplied_base.is_none() {
                    cmap.base = resolve(CMapName::from_bytes(operand.as_bytes()));
                }
            }
            _ => {}
        }
    }

    cmap.metadata = Metadata {
        character_collection: character_collection(registry, ordering, supplement),
        name,
        writing_mode,
    };
    if supplied_base.is_some() {
        cmap.base = supplied_base;
    }
    Ok(cmap.finish())
}

/// The character collection `/CIDSystemInfo` names, where it gives all
/// three entries: pdf.js's issue 3323 has one without them all, and it
/// is passed over.
fn character_collection(
    registry: Option<Vec<u8>>,
    ordering: Option<Vec<u8>>,
    supplement: Option<i32>,
) -> Option<CharacterCollection> {
    Some(CharacterCollection {
        family: CidFamily::from_registry_ordering(&registry?, &ordering?),
        supplement: supplement?,
    })
}

/// The next token inside a section; none at the end and where the lexer
/// refuses a token, and the section is refused at either.
fn next<'a>(lexer: &mut Lexer<'a>) -> Option<Token<'a>> {
    lexer.read().ok().flatten()
}

/// The next token's bytes, a string's decoded or a name's.
fn read_string_or_name(lexer: &mut Lexer<'_>) -> Option<Vec<u8>> {
    match next(lexer)? {
        Token::String(string) => Some(string.decode()),
        Token::Name(name) => Some(name.as_bytes().to_vec()),
        Token::Number(_) | Token::Procedure(_) => None,
    }
}

/// The next token, an integer.
fn read_integer(lexer: &mut Lexer<'_>) -> Option<i32> {
    match next(lexer)? {
        Token::Number(Number::Integer(value)) => Some(value),
        _ => None,
    }
}

/// The next token, a writing mode: 0 horizontal, 1 vertical.
fn read_writing_mode(lexer: &mut Lexer<'_>) -> Option<WritingMode> {
    match read_integer(lexer)? {
        0 => Some(WritingMode::Horizontal),
        1 => Some(WritingMode::Vertical),
        _ => None,
    }
}

/// The entries of a `begincodespacerange` section, each a low and a high
/// code of one length.
fn read_codespace_ranges(
    lexer: &mut Lexer<'_>,
    ranges: &mut Vec<CodespaceRange>,
    buffer: &mut Vec<u8>,
) -> Option<()> {
    loop {
        let token = next(lexer)?;
        if is_operator(&token, b"endcodespacerange") {
            return Some(());
        }
        let low = code_of(&token, buffer)?;
        let number_bytes = u8::try_from(buffer.len()).ok()?;
        let high = read_code(lexer, buffer)?;
        if buffer.len() != usize::from(number_bytes) {
            return None;
        }
        ranges.push(CodespaceRange {
            number_bytes,
            low,
            high,
        });
    }
}

/// The entries of a `begincidrange` or `beginnotdefrange` section up to
/// `end`, each a first and a last code and the first code's CID.
fn read_ranges(
    lexer: &mut Lexer<'_>,
    ranges: &mut PartitionedRanges,
    buffer: &mut Vec<u8>,
    end: &[u8],
) -> Option<()> {
    loop {
        let token = next(lexer)?;
        if is_operator(&token, end) {
            return Some(());
        }
        let start = code_of(&token, buffer)?;
        let byte_len = buffer.len();
        let last = read_code(lexer, buffer)?;
        let cid_start = u32::try_from(read_integer(lexer)?).ok()?;
        ranges.push(
            byte_len,
            CidRange {
                range: Range { start, end: last },
                cid_start,
            },
        );
    }
}

/// The entries of a `begincidchar` or `beginnotdefchar` section up to
/// `end`, each a code and its CID.
fn read_chars(
    lexer: &mut Lexer<'_>,
    ranges: &mut PartitionedRanges,
    buffer: &mut Vec<u8>,
    end: &[u8],
) -> Option<()> {
    loop {
        let token = next(lexer)?;
        if is_operator(&token, end) {
            return Some(());
        }
        let code = code_of(&token, buffer)?;
        let byte_len = buffer.len();
        let cid_start = u32::try_from(read_integer(lexer)?).ok()?;
        ranges.push(
            byte_len,
            CidRange {
                range: Range {
                    start: code,
                    end: code,
                },
                cid_start,
            },
        );
    }
}

/// The entries of a `beginbfchar` section, each a code and its text; an
/// entry with no text is passed over (upstream's #1729).
fn read_bf_chars(
    lexer: &mut Lexer<'_>,
    entries: &mut Vec<BfRange>,
    buffer: &mut Vec<u8>,
) -> Option<()> {
    loop {
        let token = next(lexer)?;
        if is_operator(&token, b"endbfchar") {
            return Some(());
        }
        let code = code_of(&token, buffer)?;
        let Token::String(text) = next(lexer)? else {
            return None;
        };
        text.decode_into(buffer);
        if let Some(destination) = utf16_units(buffer) {
            entries.push(BfRange {
                range: Range {
                    start: code,
                    end: code,
                },
                destination,
            });
        }
    }
}

/// The entries of a `beginbfrange` section: a first and a last code, then
/// the first code's text, which each following code counts up, or an
/// array of each code's text. An array keeps the texts it gives for the
/// codes of its range, whether it gives fewer or more; an entry with no
/// text is passed over.
fn read_bf_ranges(
    lexer: &mut Lexer<'_>,
    entries: &mut Vec<BfRange>,
    buffer: &mut Vec<u8>,
) -> Option<()> {
    loop {
        let token = next(lexer)?;
        if is_operator(&token, b"endbfrange") {
            return Some(());
        }
        let start = code_of(&token, buffer)?;
        let end = read_code(lexer, buffer)?;
        let destination = next(lexer)?;
        match destination {
            Token::String(text) => {
                text.decode_into(buffer);
                if let Some(destination) = utf16_units(buffer) {
                    entries.push(BfRange {
                        range: Range { start, end },
                        destination,
                    });
                }
            }
            _ if is_operator(&destination, b"[") => {
                read_bf_array(lexer, entries, buffer, start, end)?;
            }
            _ => return None,
        }
    }
}

/// The texts of a `beginbfrange` array up to its `]`, the first of the
/// code `start`, each next of the code after, none past `end`.
fn read_bf_array(
    lexer: &mut Lexer<'_>,
    entries: &mut Vec<BfRange>,
    buffer: &mut Vec<u8>,
    start: u32,
    end: u32,
) -> Option<()> {
    let mut code = Some(start);
    loop {
        let token = next(lexer)?;
        if is_operator(&token, b"]") {
            return Some(());
        }
        let Token::String(text) = token else {
            return None;
        };
        text.decode_into(buffer);
        if let Some(current) = code.filter(|current| *current <= end) {
            if let Some(destination) = utf16_units(buffer) {
                entries.push(BfRange {
                    range: Range {
                        start: current,
                        end: current,
                    },
                    destination,
                });
            }
            code = current.checked_add(1);
        }
    }
}

/// Whether `token` is the operator `expected`: a name written without a
/// slash.
fn is_operator(token: &Token<'_>, expected: &[u8]) -> bool {
    matches!(token, Token::Name(name) if !name.is_literal() && name.as_bytes() == expected)
}

/// The code `token` writes, a string of one to four bytes, its bytes left
/// in `buffer`.
fn code_of(token: &Token<'_>, buffer: &mut Vec<u8>) -> Option<u32> {
    let Token::String(string) = token else {
        return None;
    };
    string.decode_into(buffer);
    value_of(buffer)
}

/// The next token's code, its bytes left in `buffer`.
fn read_code(lexer: &mut Lexer<'_>, buffer: &mut Vec<u8>) -> Option<u32> {
    let token = next(lexer)?;
    code_of(&token, buffer)
}

/// The UTF-16 units of `bytes`, big-endian; where the bytes are odd in
/// number, the first is a unit of its own (as some writers put it). None
/// for no bytes.
fn utf16_units(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.is_empty() {
        return None;
    }
    let (single, pairs) = bytes.split_at(bytes.len() % 2);
    let mut units = Vec::with_capacity(bytes.len().div_ceil(2));
    units.extend(single.iter().map(|byte| u16::from(*byte)));
    units.extend(
        pairs
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair)),
    );
    Some(units)
}

/// The value of a code of one to four bytes, the first the most
/// significant; none for any other length.
fn value_of(bytes: &[u8]) -> Option<u32> {
    if !(1..=4).contains(&bytes.len()) {
        return None;
    }
    Some(
        bytes
            .iter()
            .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte)),
    )
}

#[cfg(test)]
mod tests {
    use crate::cmap::parse::{utf16_units, value_of};

    /// Verifies: REQ-PDF-37. Technique: equivalence partitioning
    /// (no bytes, an even number, an odd number). Oracle: specification
    /// (UTF-16BE, ISO 32000-2 section 9.10.3; an odd leading byte a unit
    /// of its own, upstream's rule).
    #[test]
    fn a_destination_s_bytes_are_utf16_units_with_an_odd_first_byte_its_own() {
        assert_eq!(utf16_units(&[]), None);
        assert_eq!(
            utf16_units(&[0x00, 0x41, 0xD8, 0x40]),
            Some(vec![0x0041, 0xD840])
        );
        assert_eq!(utf16_units(&[0x20, 0x00, 0x41]), Some(vec![0x0020, 0x0041]));
    }

    /// Verifies: REQ-PDF-37. Technique: boundary value analysis
    /// (zero, one, four and five bytes). Oracle: specification (a code is
    /// one to four bytes, section 9.7.6.2).
    #[test]
    fn a_code_is_one_to_four_bytes_the_first_the_most_significant() {
        assert_eq!(value_of(&[]), None);
        assert_eq!(value_of(&[0x41]), Some(0x41));
        assert_eq!(value_of(&[0xD8, 0x84, 0xDF, 0x50]), Some(0xD884_DF50));
        assert_eq!(value_of(&[1, 2, 3, 4, 5]), None);
    }
}
