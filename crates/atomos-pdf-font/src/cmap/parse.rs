// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-cmap`: `hayro-cmap/src/parse.rs`; the lexing by
//! atomos-pdf-syntax's PostScript lexer on the document's budget, a refusal by
//! the budget said as its own, a `usecmap` resolved among the predefined
//! `CMap`s alone, and a `bfrange` array that keeps what it maps when it is
//! shorter or longer than its range are atomos's own.
//!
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
//! that is not what the section holds, refuses the whole `CMap`: a
//! half-read map would give wrong CIDs silently.
//! The program is read on the document's budget: its tokens' work and
//! its strings' bytes are drawn from it, and a stop of the budget refuses
//! the `CMap` too, as the budget's own ([`Error::Stopped`], or the lexer's
//! stop under [`Error::Lexed`]).

use atomos_budget::{Budget, Stop, Stored};
use atomos_pdf_syntax::postscript::{Lexer, Number, String as PostScriptString, Token};

use crate::cmap::{
    BfRange, CMap, CMapName, CharacterCollection, CidFamily, CidRange, CodespaceRange, Error,
    Metadata, PartitionedRanges, Range, WritingMode,
};
use crate::font::Shared;

/// The `CMap` written in `data`, its tokens' work and its strings' bytes
/// drawn from `budget`. With `supplied_base`, it extends that one and its
/// own `usecmap` is passed over; without it, `resolve` is asked for the
/// `CMap` a `usecmap` names, and a name it does not know leaves the `CMap`
/// without a base.
pub(super) fn read(
    data: &[u8],
    budget: &Budget,
    supplied_base: Option<Shared<CMap>>,
    resolve: &dyn Fn(CMapName<'_>) -> Option<Shared<CMap>>,
) -> Result<CMap, Error> {
    let mut lexer = Lexer::new(data, budget);
    let mut cmap = CMap::empty();
    let mut registry = None;
    let mut ordering = None;
    let mut supplement = None;
    let mut name = None;
    let mut writing_mode = None;
    let mut previous: Option<Token<'_>> = None;
    let mut reading = Reading {
        lexer: &mut lexer,
        budget,
    };

    // A lexer error refuses the program; its end ends the loop.
    while let Some(token) = reading.next()? {
        let before = previous.replace(token);
        let Token::Name(word) = token else {
            continue;
        };
        if word.is_literal() {
            match word.as_bytes() {
                // Some writers give the registry and the ordering as
                // names instead of strings.
                b"Registry" => registry = reading.string_or_name()?,
                b"Ordering" => ordering = reading.string_or_name()?,
                b"Supplement" => supplement = reading.integer()?,
                b"CMapName" => {
                    name = match reading.next()? {
                        Some(Token::Name(value)) => Some(value.as_bytes().to_vec()),
                        _ => None,
                    };
                }
                b"WMode" => writing_mode = reading.writing_mode()?,
                _ => {}
            }
            continue;
        }
        match word.as_bytes() {
            b"begincodespacerange" => reading.codespace_ranges(&mut cmap.codespace_ranges)?,
            b"begincidrange" => {
                reading.ranges(&mut cmap.cid_ranges, "begincidrange", b"endcidrange")?;
            }
            b"begincidchar" => {
                reading.chars(&mut cmap.cid_ranges, "begincidchar", b"endcidchar")?;
            }
            b"beginnotdefrange" => reading.ranges(
                &mut cmap.notdef_ranges,
                "beginnotdefrange",
                b"endnotdefrange",
            )?,
            b"beginnotdefchar" => {
                reading.chars(&mut cmap.notdef_ranges, "beginnotdefchar", b"endnotdefchar")?;
            }
            b"beginbfchar" => reading.bf_chars(&mut cmap.bf_entries)?,
            b"beginbfrange" => reading.bf_ranges(&mut cmap.bf_entries)?,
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
        character_collection: character_collection(
            registry.as_ref().map(Text::as_bytes),
            ordering.as_ref().map(Text::as_bytes),
            supplement,
        ),
        name,
        writing_mode,
    };
    if supplied_base.is_some() {
        cmap.base = supplied_base;
    }
    Ok(cmap.finish())
}

/// The character collection `/CIDSystemInfo` names, where it gives all
/// three entries: pdf.js issue 3323
/// (<https://github.com/mozilla/pdf.js/issues/3323>) has one without them
/// all, and it is passed over.
fn character_collection(
    registry: Option<&[u8]>,
    ordering: Option<&[u8]>,
    supplement: Option<i32>,
) -> Option<CharacterCollection> {
    Some(CharacterCollection {
        family: CidFamily::from_registry_ordering(registry?, ordering?),
        supplement: supplement?,
    })
}

/// A text a literal name takes: a string's bytes, decoded and held of the
/// budget, or a name's own.
enum Text<'a> {
    Decoded(Stored<Vec<u8>>),
    Name(&'a [u8]),
}

impl Text<'_> {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Decoded(bytes) => bytes,
            Self::Name(bytes) => bytes,
        }
    }
}

/// The program's tokens as the reader takes them, and the budget its
/// strings' bytes are drawn from.
struct Reading<'l, 'a> {
    lexer: &'l mut Lexer<'a>,
    budget: &'l Budget,
}

impl<'a> Reading<'_, 'a> {
    /// The next token; none at the end of the program.
    fn next(&mut self) -> Result<Option<Token<'a>>, Error> {
        self.lexer.read().map_err(Error::Lexed)
    }

    /// The next token inside the section `section`, which the end of the
    /// program breaks.
    fn token(&mut self, section: &'static str) -> Result<Token<'a>, Error> {
        self.next()?.ok_or(Error::Section(section))
    }

    /// The bytes `string` decodes to, held of the budget.
    fn decoded(&self, string: &PostScriptString<'_>) -> Result<Stored<Vec<u8>>, Error> {
        string
            .decode(self.budget)
            .map_err(|exhausted| Error::Stopped(Stop::Exhausted(exhausted)))
    }

    /// The next token's text, a string's decoded or a name's; none for a
    /// token of another kind or at the end.
    fn string_or_name(&mut self) -> Result<Option<Text<'a>>, Error> {
        Ok(match self.next()? {
            Some(Token::String(string)) => Some(Text::Decoded(self.decoded(&string)?)),
            Some(Token::Name(name)) => Some(Text::Name(name.as_bytes())),
            Some(Token::Number(_) | Token::Procedure(_)) | None => None,
        })
    }

    /// The next token, where it is an integer.
    fn integer(&mut self) -> Result<Option<i32>, Error> {
        Ok(match self.next()? {
            Some(Token::Number(Number::Integer(value))) => Some(value),
            _ => None,
        })
    }

    /// The next token, where it is a writing mode: 0 horizontal, 1
    /// vertical.
    fn writing_mode(&mut self) -> Result<Option<WritingMode>, Error> {
        Ok(match self.integer()? {
            Some(0) => Some(WritingMode::Horizontal),
            Some(1) => Some(WritingMode::Vertical),
            _ => None,
        })
    }

    /// The code `token` writes in the section `section`, a string of one to
    /// four bytes, and its length.
    fn code_of(&self, token: &Token<'_>, section: &'static str) -> Result<(u32, usize), Error> {
        let Token::String(string) = token else {
            return Err(Error::Section(section));
        };
        let bytes = self.decoded(string)?;
        let value = value_of(&bytes).ok_or(Error::Section(section))?;
        Ok((value, bytes.len()))
    }

    /// The next token's code in the section `section`, and its length.
    fn code(&mut self, section: &'static str) -> Result<(u32, usize), Error> {
        let token = self.token(section)?;
        self.code_of(&token, section)
    }

    /// The next token's CID in the section `section`.
    fn cid(&mut self, section: &'static str) -> Result<u32, Error> {
        self.integer()?
            .and_then(|cid| u32::try_from(cid).ok())
            .ok_or(Error::Section(section))
    }

    /// The UTF-16 units of the string `token` writes in the section
    /// `section`; none where it writes no bytes.
    fn units_of(
        &self,
        token: &Token<'_>,
        section: &'static str,
    ) -> Result<Option<Vec<u16>>, Error> {
        let Token::String(text) = token else {
            return Err(Error::Section(section));
        };
        Ok(utf16_units(&self.decoded(text)?))
    }

    /// The entries of a `begincodespacerange` section, each a low and a
    /// high code of one length.
    fn codespace_ranges(&mut self, ranges: &mut Vec<CodespaceRange>) -> Result<(), Error> {
        const SECTION: &str = "begincodespacerange";
        loop {
            let token = self.token(SECTION)?;
            if is_operator(&token, b"endcodespacerange") {
                return Ok(());
            }
            let (low, length) = self.code_of(&token, SECTION)?;
            let (high, high_length) = self.code(SECTION)?;
            if high_length != length {
                return Err(Error::Section(SECTION));
            }
            ranges.push(CodespaceRange {
                number_bytes: u8::try_from(length).map_err(|_| Error::Section(SECTION))?,
                low,
                high,
            });
        }
    }

    /// The entries of a `begincidrange` or `beginnotdefrange` section up
    /// to `end`, each a first and a last code and the first code's CID.
    fn ranges(
        &mut self,
        ranges: &mut PartitionedRanges,
        section: &'static str,
        end: &[u8],
    ) -> Result<(), Error> {
        loop {
            let token = self.token(section)?;
            if is_operator(&token, end) {
                return Ok(());
            }
            let (start, byte_len) = self.code_of(&token, section)?;
            let (last, _) = self.code(section)?;
            let cid_start = self.cid(section)?;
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
    fn chars(
        &mut self,
        ranges: &mut PartitionedRanges,
        section: &'static str,
        end: &[u8],
    ) -> Result<(), Error> {
        loop {
            let token = self.token(section)?;
            if is_operator(&token, end) {
                return Ok(());
            }
            let (code, byte_len) = self.code_of(&token, section)?;
            let cid_start = self.cid(section)?;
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

    /// The entries of a `beginbfchar` section, each a code and its text;
    /// an entry with no text is passed over
    /// (hayro-cmap pull request 1729).
    fn bf_chars(&mut self, entries: &mut Vec<BfRange>) -> Result<(), Error> {
        const SECTION: &str = "beginbfchar";
        loop {
            let token = self.token(SECTION)?;
            if is_operator(&token, b"endbfchar") {
                return Ok(());
            }
            let (code, _) = self.code_of(&token, SECTION)?;
            let text = self.token(SECTION)?;
            if let Some(destination) = self.units_of(&text, SECTION)? {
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

    /// The entries of a `beginbfrange` section: a first and a last code,
    /// then the first code's text, which each following code counts up, or
    /// an array of each code's text. An array keeps the texts it gives for
    /// the codes of its range, whether it gives fewer or more; an entry
    /// with no text is passed over.
    fn bf_ranges(&mut self, entries: &mut Vec<BfRange>) -> Result<(), Error> {
        const SECTION: &str = "beginbfrange";
        loop {
            let token = self.token(SECTION)?;
            if is_operator(&token, b"endbfrange") {
                return Ok(());
            }
            let (start, _) = self.code_of(&token, SECTION)?;
            let (end, _) = self.code(SECTION)?;
            let destination = self.token(SECTION)?;
            if is_operator(&destination, b"[") {
                self.bf_array(entries, start, end)?;
            } else if let Some(destination) = self.units_of(&destination, SECTION)? {
                entries.push(BfRange {
                    range: Range { start, end },
                    destination,
                });
            }
        }
    }

    /// The texts of a `beginbfrange` array up to its `]`, the first of the
    /// code `start`, each next of the code after, none past `end`.
    fn bf_array(&mut self, entries: &mut Vec<BfRange>, start: u32, end: u32) -> Result<(), Error> {
        const SECTION: &str = "beginbfrange";
        let mut code = Some(start);
        loop {
            let token = self.token(SECTION)?;
            if is_operator(&token, b"]") {
                return Ok(());
            }
            let units = self.units_of(&token, SECTION)?;
            if let Some(current) = code.filter(|current| *current <= end) {
                if let Some(destination) = units {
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
}

/// Whether `token` is the operator `expected`: a name written without a
/// slash.
fn is_operator(token: &Token<'_>, expected: &[u8]) -> bool {
    matches!(token, Token::Name(name) if !name.is_literal() && name.as_bytes() == expected)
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
    /// (UTF-16BE, ISO 32000-2 section 9.10.3; a destination of an odd
    /// number of bytes, which the section does not define, has its leading
    /// byte read as a unit of its own, as some writers put it).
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
