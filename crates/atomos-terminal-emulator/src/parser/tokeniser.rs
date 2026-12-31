// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-glue.hh, `StringTokeniser`), by Christian
// Persch, under the LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as
// section 2 of the LGPL lets; the notice is in this crate's ATTRIBUTION.md;
// changed for atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser-glue.hh`; `StringTokeniser` alone, translated
//! into Rust.
//!
//! The tokens of a control string: an OSC or DCS string split at a
//! separator, `;` between its parameters, `:` inside one.
//!
//! A string of n separators has n + 1 tokens: the empty string is one empty
//! token, and a separator at either end makes an empty token there. Each
//! token reads as a number of at most 16 bits, or as the default when it is
//! empty, as the parser reads a parameter.

/// The tokens of a string (VTE's `StringTokeniser` and its iterator): an
/// iterator that yields each [`Token`] in turn.
#[derive(Debug, Clone)]
pub struct Tokeniser<'a> {
    /// The string split.
    string: &'a str,
    /// The separator.
    separator: char,
    /// Where the next token begins; `None` past the last.
    position: Option<usize>,
}

impl<'a> Tokeniser<'a> {
    /// The tokens of `string` between the separators `separator`.
    #[must_use]
    pub const fn new(string: &'a str, separator: char) -> Self {
        Self {
            string,
            separator,
            position: Some(0),
        }
    }
}

impl<'a> Iterator for Tokeniser<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        let start = self.position?;
        let rest = self.string.get(start..).unwrap_or_default();
        let end = rest
            .find(self.separator)
            .map_or(self.string.len(), |found| start + found);
        self.position = (end < self.string.len()).then(|| end + self.separator.len_utf8());
        Some(Token {
            string: self.string,
            start,
            end,
        })
    }
}

/// One token of a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    /// The whole string the token is of.
    string: &'a str,
    /// Where the token begins.
    start: usize,
    /// Where it ends, at its separator or at the string's end.
    end: usize,
}

impl<'a> Token<'a> {
    /// The token's text.
    #[must_use]
    pub fn text(&self) -> &'a str {
        self.string.get(self.start..self.end).unwrap_or_default()
    }

    /// The token's length in bytes (VTE's `size`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.end - self.start
    }

    /// Whether the token is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end == self.start
    }

    /// The string from the token's beginning to the end, the separators
    /// after it included (VTE's `string_remaining`).
    #[must_use]
    pub fn remaining(&self) -> &'a str {
        self.string.get(self.start..).unwrap_or_default()
    }

    /// The token as a number: -1 for an empty token, the default; `None`
    /// for one that holds anything but the digits 0 to 9, or a value past
    /// 16 bits (VTE's `number`).
    #[must_use]
    pub fn number(&self) -> Option<i32> {
        let text = self.text();
        if text.is_empty() {
            return Some(-1);
        }
        let mut value: i32 = 0;
        for byte in text.bytes() {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + i32::from(byte - b'0');
            if value > 0xffff {
                return None;
            }
        }
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::Tokeniser;

    /// Verifies: REQ-TERMINAL-1. Technique: partition. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_glue_string_tokeniser`).
    #[test]
    fn a_string_splits_into_its_tokens_their_lengths_rests_and_numbers() {
        let string = "a;1b:17:test::b:;3;5;def;17 a;ghi;";
        let tokens: Vec<_> = Tokeniser::new(string, ';').collect();
        let texts: Vec<_> = tokens.iter().map(super::Token::text).collect();
        assert_eq!(
            texts,
            ["a", "1b:17:test::b:", "3", "5", "def", "17 a", "ghi", ""]
        );
        let mut position = 0;
        let mut remaining = string.len();
        for (token, length) in tokens.iter().zip([1, 14, 1, 1, 3, 4, 3, 0]) {
            assert_eq!(token.len(), length);
            assert_eq!(token.is_empty(), length == 0);
            assert_eq!(token.remaining().len(), remaining);
            assert_eq!(token.remaining(), &string[position..]);
            position += length + 1;
            remaining = remaining.saturating_sub(length + 1);
        }
        assert_eq!(position, string.len() + 1);
        let numbers: Vec<_> = tokens.iter().map(super::Token::number).collect();
        assert_eq!(
            numbers,
            [None, None, Some(3), Some(5), None, None, None, Some(-1)]
        );
        let inner: Vec<_> = Tokeniser::new(tokens[1].text(), ':')
            .map(|token| token.text())
            .collect();
        assert_eq!(inner, ["1b", "17", "test", "", "b", ""]);
        let texts: Vec<_> = Tokeniser::new("abc;defghi", ';')
            .map(|token| token.text())
            .collect();
        assert_eq!(texts, ["abc", "defghi"]);
        let texts: Vec<_> = Tokeniser::new(";abc", ';')
            .map(|token| token.text())
            .collect();
        assert_eq!(texts, ["", "abc"]);
        let texts: Vec<_> = Tokeniser::new("", ';').map(|token| token.text()).collect();
        assert_eq!(texts, [""]);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
    /// parser-glue.hh (`number`: a value past 16 bits is no number).
    #[test]
    fn a_number_holds_sixteen_bits_and_leading_zeros() {
        let number = |text: &str| {
            Tokeniser::new(text, ';')
                .next()
                .and_then(|token| token.number())
        };
        assert_eq!(number("65535"), Some(65535));
        assert_eq!(number("65536"), None);
        assert_eq!(number("0000000000065535"), Some(65535));
        assert_eq!(number("0"), Some(0));
        assert_eq!(number("-1"), None);
        assert_eq!(number("1\u{e9}"), None);
    }

    /// Verifies: REQ-TERMINAL-1. Technique: partition. Oracle: specification
    /// (a separator of more than one byte splits as one).
    #[test]
    fn a_separator_of_more_than_one_byte_splits_the_string() {
        let texts: Vec<_> = Tokeniser::new("a\u{e9}b\u{e9}", '\u{e9}')
            .map(|token| token.text())
            .collect();
        assert_eq!(texts, ["a", "b", ""]);
    }
}
