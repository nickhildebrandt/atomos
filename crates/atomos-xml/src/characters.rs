// SPDX-License-Identifier: Apache-2.0

//! Follows `quick-xml`: `src/utils.rs`; the productions of a name and of a
//! character held, and the escaping, are atomos's own.
//!
//! The characters of XML 1.0, as its productions name them: the characters
//! a document may hold at all, its whitespace, the characters a name begins
//! and goes on with, and the escaping a text is written with so that it
//! reads back as itself. What the reader asks of a character, and what a
//! writer of XML asks of one, is answered here once.

use std::borrow::Cow;

/// Whether XML 1.0 can hold `character` at all: a tab, a line feed, a
/// carriage return and everything from the space on but the surrogates
/// and U+FFFE and U+FFFF (XML 1.0, production 2).
#[must_use]
pub fn holds(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

/// The byte of the first character of `text` XML 1.0 cannot hold, told by
/// its bytes; none where it holds every one. A control character below the
/// space but the tab, the line feed and the carriage return, and U+FFFE
/// and U+FFFF, `EF BF BE` and `EF BF BF` in UTF-8, are all it cannot hold,
/// since UTF-8 encodes no surrogate. One pass over the bytes, with no
/// character decoded.
pub(crate) fn unheld(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\t' | b'\n' | b'\r' => {}
            0..=0x1f => return Some(at),
            0xef if bytes.get(at + 1) == Some(&0xbf)
                && matches!(bytes.get(at + 2), Some(0xbe | 0xbf)) =>
            {
                return Some(at);
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// Whether `character` is whitespace as XML says it (production 3): a
/// space, a tab, a line feed or a carriage return.
pub(crate) const fn is_whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

/// Whether `byte` is the byte of a character of XML's whitespace.
pub(crate) const fn is_whitespace_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whether a name may begin with `character` (XML 1.0, fifth edition,
/// production 4, `NameStartChar`).
pub(crate) const fn starts_name(character: char) -> bool {
    matches!(character,
        ':' | 'A'..='Z' | '_' | 'a'..='z'
        | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
        | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}'
        | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}'
        | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}')
}

/// Whether a name may go on with `character` (production 4a, `NameChar`).
pub(crate) const fn continues_name(character: char) -> bool {
    starts_name(character)
        || matches!(character,
            '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
}

/// How many bytes of `text`'s start are a name (production 5, `Name`): 0
/// where it begins with no character a name begins with.
pub(crate) fn name_length(text: &str) -> usize {
    let mut characters = text.char_indices();
    match characters.next() {
        Some((_, first)) if starts_name(first) => {}
        _ => return 0,
    }
    characters
        .find(|&(_, character)| !continues_name(character))
        .map_or(text.len(), |(at, _)| at)
}

/// Whether `text` is a name with no colon (Namespaces in XML 1.0,
/// production 4, `NCName`): what a prefix and a local name are, and a
/// processing instruction's target.
pub(crate) fn is_unqualified_name(text: &str) -> bool {
    !text.is_empty() && name_length(text) == text.len() && !text.contains(':')
}

/// `text` escaped for an attribute's value or an element's text, so that
/// it reads back as itself: markup's five characters as their entities,
/// and a tab, a line feed and a carriage return as their characters'
/// references, since a reader turns them into spaces in a value and a
/// carriage return into a line feed in text. The caller has made sure XML
/// [`holds`] every character.
#[must_use]
pub fn escaped(text: &str) -> Cow<'_, str> {
    if !text
        .chars()
        .any(|character| matches!(character, '<' | '>' | '&' | '"' | '\'' | '\t' | '\n' | '\r'))
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for character in text.chars() {
        match character {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    Cow::Owned(out)
}

/// `text` escaped as [`escaped`] escapes it, for a reader that trims a
/// value or folds its white space -- HTML's, or a format's own on XML:
/// besides, every white space, XML's four and Unicode's others, written by
/// its character's number, but a space between two other characters, so
/// that it reads back as itself. The caller has made sure XML [`holds`]
/// every character.
#[must_use]
pub fn escaped_spaces(text: &str) -> Cow<'_, str> {
    let last = text.chars().count().saturating_sub(1);
    let kept = |(index, character): (usize, char)| {
        !character.is_whitespace() || (character == ' ' && index != 0 && index != last)
    };
    if text.chars().enumerate().all(kept) {
        return escaped(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for (index, character) in text.chars().enumerate() {
        if kept((index, character)) {
            out.push_str(&escaped(character.encode_utf8(&mut [0; 4])));
        } else {
            out.push_str("&#");
            out.push_str(&u32::from(character).to_string());
            out.push(';');
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::{
        escaped_spaces, holds, is_unqualified_name, is_whitespace, is_whitespace_byte, name_length,
        unheld,
    };

    #[test]
    fn xml_s_whitespace_is_its_four_characters_and_no_other() {
        for whitespace in [' ', '\t', '\n', '\r'] {
            assert!(is_whitespace(whitespace), "{whitespace:?}");
            assert!(is_whitespace_byte(whitespace as u8), "{whitespace:?}");
        }
        for other in ['a', '\u{a0}', '\u{2003}', '\u{b}', '\u{c}'] {
            assert!(!is_whitespace(other), "{other:?}");
        }
        assert!(!is_whitespace_byte(0x0b));
    }

    #[test]
    fn every_character_is_held_by_its_bytes_as_by_the_production() {
        for character in (0..0x11_0000).filter_map(char::from_u32) {
            assert_eq!(
                unheld(character.encode_utf8(&mut [0; 4])).is_none(),
                holds(character),
                "{character:?}"
            );
        }
        assert_eq!(unheld("a\u{fffd}\u{effe}b"), None);
        assert_eq!(unheld("a\u{ffff}"), Some(1));
        assert_eq!(unheld("\u{e9}\tb\u{1}\u{1}"), Some(4));
        assert_eq!(unheld(""), None);
    }

    #[test]
    fn a_name_is_what_its_production_allows_from_its_first_character() {
        assert_eq!(name_length("a-b.c1 rest"), 6);
        assert_eq!(name_length("x:y="), 3);
        assert_eq!(name_length("\u{e9}t\u{e9}"), 5);
        assert_eq!(name_length("_\u{b7}\u{300}\u{203f}"), 8);
        for unnamed in ["", "1a", "-a", ".a", "\u{b7}", "\u{300}", " a", "\u{d7}"] {
            assert_eq!(name_length(unnamed), 0, "{unnamed:?}");
        }
        assert_eq!(name_length("\u{10000}\u{effff}"), 8);
        assert_eq!(name_length("\u{f0000}"), 0);
    }

    #[test]
    fn an_unqualified_name_is_a_whole_name_without_a_colon() {
        assert!(is_unqualified_name("svg"));
        for refused in ["", "a:b", ":", "a b", "1"] {
            assert!(!is_unqualified_name(refused), "{refused:?}");
        }
    }

    #[test]
    fn white_space_a_reader_would_change_is_written_by_its_number() {
        for (text, written) in [
            ("a b", "a b"),
            (" a ", "&#32;a&#32;"),
            ("a\u{a0}b\tc", "a&#160;b&#9;c"),
            ("a  b", "a  b"),
            ("\u{2003}<'>", "&#8195;&lt;&apos;&gt;"),
            ("", ""),
        ] {
            assert_eq!(escaped_spaces(text), written, "{text:?}");
        }
    }
}
