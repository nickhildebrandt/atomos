// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-tab.c`; ported to Rust, the escaping done here for PCRE2, the NUL
//! character an escape.
//!
//! What a search in the scrollback looks for: the text typed, matched
//! literally, and whether case counts.
//!
//! VTE searches with a PCRE2 pattern. Upstream escapes the text with
//! `g_regex_escape_string`, so that a person searching for `a.b` or `(x)`
//! finds those characters rather than a pattern, and makes the search
//! caseless unless the text holds a capital letter, as a search in an
//! editor does ("smart case", `kgx-tab.c`). The escaping is done here,
//! for PCRE2's syntax outside a character class, and the NUL character,
//! which would end the C string VTE is handed, is written as an escape.

/// A search, ready for VTE: the pattern and whether it ignores case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    /// A PCRE2 pattern that matches the text typed and nothing else.
    pub pattern: String,
    /// Whether case is ignored: the text has no capital letter.
    pub caseless: bool,
}

/// The characters PCRE2 reads as syntax outside a class, each escaped
/// with a backslash.
const SYNTAX: &[char] = &[
    '\\', '^', '$', '.', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}',
];

/// The search for `text`; none for empty text, which clears the search.
#[must_use]
pub fn of(text: &str) -> Option<Search> {
    if text.is_empty() {
        return None;
    }
    let mut pattern = String::with_capacity(text.len() * 2);
    for character in text.chars() {
        if character == '\0' {
            pattern.push_str("\\x{0}");
            continue;
        }
        if SYNTAX.contains(&character) {
            pattern.push('\\');
        }
        pattern.push(character);
    }
    Some(Search {
        pattern,
        caseless: !text.chars().any(char::is_uppercase),
    })
}
