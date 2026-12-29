// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the large-file policy weighs of a text (measurement 0202): how many
//! characters it has, and how many its longest line has -- counted over the
//! slices the text comes in, as a read moves them into the document, so
//! that weighing a text read costs no walk of its own over it.
//!
//! Lines end as GTK's text buffer ends them, by Pango's paragraph
//! delimiters (`pango_find_paragraph_boundary`): a line feed, a carriage
//! return, a carriage return and a line feed together, and U+2029
//! PARAGRAPH SEPARATOR; a line's length is its characters without its end.
//! The weight is the same however the text is sliced: a slice that ends
//! between the two characters of `\r\n` -- which the slices a read moves
//! never do -- counts an empty line between them, no longer than any.

/// The weight of a text: its characters and its longest line's, counted
/// slice by slice ([`Weight::add`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Weight {
    /// The characters counted.
    characters: u64,
    /// The characters of the longest line ended so far.
    longest: u64,
    /// The characters of the line not ended yet.
    open: u64,
}

impl Weight {
    /// The weight of `text`, whole.
    #[must_use]
    pub fn of(text: &str) -> Self {
        let mut weight = Self::default();
        weight.add(text);
        weight
    }

    /// Counts `text`, the slice that follows those counted.
    pub fn add(&mut self, text: &str) {
        let mut rest = text;
        while let Some((line, after)) = split_line(rest) {
            self.open = self.open.saturating_add(characters(line));
            self.longest = self.longest.max(self.open);
            self.open = 0;
            rest = after;
        }
        self.open = self.open.saturating_add(characters(rest));
        self.characters = self.characters.saturating_add(characters(text));
    }

    /// The characters counted.
    #[must_use]
    pub const fn characters(self) -> u64 {
        self.characters
    }

    /// The characters of the longest line counted, its end not counted.
    #[must_use]
    pub const fn longest_line(self) -> u64 {
        if self.open > self.longest {
            self.open
        } else {
            self.longest
        }
    }
}

/// Where the first `count` lines of `text` end, in bytes, their line ends
/// taken with them: where a read's step of lines ends, never between the
/// two characters of `\r\n`; `None` where `text` has fewer line ends.
#[must_use]
pub fn end_of_lines(text: &str, count: usize) -> Option<usize> {
    let mut rest = text;
    for _ in 0..count {
        rest = split_line(rest)?.1;
    }
    Some(text.len() - rest.len())
}

/// The characters of `text`.
fn characters(text: &str) -> u64 {
    u64::try_from(text.chars().count()).unwrap_or(u64::MAX)
}

/// `text` parted at its first line end: the line before it and the text
/// after it, where it has one.
fn split_line(text: &str) -> Option<(&str, &str)> {
    let at = text.find(['\n', '\r', '\u{2029}'])?;
    let (line, end) = text.split_at(at);
    let length = match end.as_bytes() {
        [b'\r', b'\n', ..] => 2,
        [b'\r' | b'\n', ..] => 1,
        _ => '\u{2029}'.len_utf8(),
    };
    Some((line, &end[length..]))
}
