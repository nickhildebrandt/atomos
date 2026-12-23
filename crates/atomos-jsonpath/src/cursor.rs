// SPDX-License-Identifier: Apache-2.0

//! A place in a text being read, character by character: what the query's
//! reader and the regexp's reader both stand on.

use crate::refusal::{Found, Refusal};

/// A text, and how far into it reading has come.
#[derive(Debug, Clone)]
pub(crate) struct Cursor<'t> {
    /// The text read.
    text: &'t str,
    /// The byte where reading stands, a character's boundary.
    offset: usize,
}

impl<'t> Cursor<'t> {
    /// A cursor at the start of `text`.
    pub(crate) fn new(text: &'t str) -> Self {
        Self { text, offset: 0 }
    }

    /// The byte where reading stands.
    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// Reading put back to `offset`, a place it stood at before.
    pub(crate) fn rewind(&mut self, offset: usize) {
        self.offset = offset;
    }

    /// What is left to read.
    pub(crate) fn rest(&self) -> &'t str {
        self.text.get(self.offset..).unwrap_or_default()
    }

    /// The text from `offset` to where reading stands.
    pub(crate) fn since(&self, offset: usize) -> &'t str {
        self.text.get(offset..self.offset).unwrap_or_default()
    }

    /// The next character, not read.
    pub(crate) fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    /// The character after the next, not read.
    pub(crate) fn peek_second(&self) -> Option<char> {
        self.rest().chars().nth(1)
    }

    /// The next character, read.
    pub(crate) fn advance(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.offset += character.len_utf8();
        Some(character)
    }

    /// Whether the next character is `character`, read if it is.
    pub(crate) fn eat(&mut self, character: char) -> bool {
        if self.peek() == Some(character) {
            self.offset += character.len_utf8();
            true
        } else {
            false
        }
    }

    /// Whether the text goes on with `word`, read if it does.
    pub(crate) fn eat_word(&mut self, word: &str) -> bool {
        if self.rest().starts_with(word) {
            self.offset += word.len();
            true
        } else {
            false
        }
    }

    /// A refusal where reading stands, of what is next.
    pub(crate) fn refusal(&self, expected: &'static str) -> Refusal {
        let found = self.peek().map_or(Found::End, Found::Character);
        Refusal::new(self.text, self.offset, expected, found)
    }

    /// A refusal at `offset`, of `found` said in words.
    pub(crate) fn refusal_at(&self, offset: usize, expected: &'static str, found: &str) -> Refusal {
        Refusal::new(self.text, offset, expected, Found::Said(found.to_owned()))
    }
}
