// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-document-statistics.c`,
//! `src/line-reader-private.h`; ported to Rust, counted in one pass without Pango and two of
//! upstream's miscounts mended.
//!
//! What the properties panel counts of a document: its characters, its
//! lines, its white space, its words, and its characters that are not
//! white space. Ported from GNOME Text Editor's
//! src/editor-document-statistics.c, which counted on a thread of its own
//! with Pango's text attributes (`pango_get_log_attrs`) one line at a time.
//!
//! # What is counted
//!
//! - **Characters**: every Unicode scalar value of the text
//!   (`g_utf8_strlen`).
//! - **Lines**: one for each line feed, and one for text after the last
//!   (upstream's `LineReader`, src/line-reader-private.h): no text is no
//!   line, `a` one, `a\n` one, `a\nb` two. A carriage return alone ends no
//!   line.
//! - **Spaces**: every character GLib's `g_unichar_isspace` calls white
//!   space, which Pango's `is_white` is: tab, line feed, form feed, carriage
//!   return, and the separators of the general categories `Zs`, `Zl` and
//!   `Zp`.
//! - **Words**: Pango's word starts (`is_word_start`, `default_break` in
//!   pango/break.c): a letter or a number after a character that is
//!   neither, nor a mark or a format character, starts a word; a word runs
//!   on through letters, numbers, marks (`Mn`, `Mc`, `Me`) and format
//!   characters (`Cf`, the soft hyphen and the joiners among them); and a
//!   word of letters starts anew where Pango's Japanese rule ends it, at a
//!   change out of hiragana, out of katakana, or into or out of Pango's
//!   Japanese range, U+2F00 to U+30FF. `don't` is two words, `e-mail` two, `3.14` two,
//!   `foo_bar` two, `cafe\u{301}` one.
//! - **Printable characters**: the characters that are not white space.
//!
//! The classes of the characters are GLib's, of Unicode 16.0 (the
//! `categories` table, generated from GLib 2.84). Pango tailors its word
//! starts for Thai with
//! libthai's dictionary, which finds the words of a Thai text that runs
//! without spaces; here a run of Thai letters is one word.
//!
//! # What upstream counted wrong
//!
//! - Pango gives a line's attributes one for each character, and one for
//!   its end; upstream sized and read them by the line's bytes
//!   (src/editor-document-statistics.c:313-330). A line of characters
//!   beyond ASCII therefore counted its end's attribute, which says white
//!   space, and then the attributes an earlier, longer line had left in the
//!   reused array: its spaces and its word starts, counted again.
//! - Upstream counted a line's end as one space, by the character after
//!   the line (`line[len]`), which for a line ended by a carriage return
//!   and a line feed is the carriage return alone: a document of Windows
//!   line ends counted one character of every line end as printable.
//!   Here both are white space, as each is.
//!
//! # Bounds
//!
//! The counts are made in one pass over the text, copying nothing and
//! keeping a few words of state: [`count`] counts a text, and a
//! [`Counter`] counts one handed over in parts, between which the program
//! asks its cancel flag, so that a hundred-megabyte document need not be
//! one slice and is not counted after the person has moved on.

mod categories;

use categories::Class;

/// What is counted of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Statistics {
    /// Its characters.
    pub characters: u64,
    /// Its lines.
    pub lines: u64,
    /// Its characters of white space.
    pub spaces: u64,
    /// Its words.
    pub words: u64,
}

impl Statistics {
    /// The characters that are not white space.
    #[must_use]
    pub fn printable(&self) -> u64 {
        self.characters - self.spaces
    }
}

/// What a word is made of so far: Pango's `current_word_type`, and the
/// last letter or number of the word (`last_word_letter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    /// No word runs.
    Outside,
    /// A word started by a letter runs; its last letter or number.
    Letters(char),
    /// A word started by a number runs; its last letter or number.
    Numbers(char),
}

/// Counts a text handed over in parts.
#[derive(Debug, Clone)]
pub struct Counter {
    /// What is counted so far.
    statistics: Statistics,
    /// The word that runs at the end of what is counted so far.
    word: Word,
    /// Whether characters follow the last line feed.
    line_open: bool,
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

impl Counter {
    /// A counter that has counted nothing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            statistics: Statistics::default(),
            word: Word::Outside,
            line_open: false,
        }
    }

    /// Counts the next part of the text.
    pub fn feed(&mut self, text: &str) {
        for character in text.chars() {
            self.statistics.characters += 1;
            if is_white(character) {
                self.statistics.spaces += 1;
            }
            if character == '\n' {
                self.statistics.lines += 1;
                self.line_open = false;
            } else {
                self.line_open = true;
            }
            if self.starts_word(character) {
                self.statistics.words += 1;
            }
        }
    }

    /// What was counted of the whole text.
    #[must_use]
    pub fn finish(self) -> Statistics {
        let mut statistics = self.statistics;
        if self.line_open {
            statistics.lines += 1;
        }
        statistics
    }

    /// Takes a character into the word that runs, and says whether it
    /// starts a word.
    fn starts_word(&mut self, character: char) -> bool {
        let class = class(character);
        match (self.word, class) {
            (Word::Outside, Some(Class::Letter)) => {
                self.word = Word::Letters(character);
                true
            }
            (Word::Outside, Some(Class::Number)) => {
                self.word = Word::Numbers(character);
                true
            }
            (Word::Outside, Some(Class::Joining) | None) | (_, Some(Class::Joining)) => false,
            (Word::Letters(last), Some(Class::Letter)) => {
                self.word = Word::Letters(character);
                ends_japanese_word(last, character)
            }
            (Word::Letters(_), Some(Class::Number)) => {
                self.word = Word::Letters(character);
                false
            }
            (Word::Numbers(_), Some(Class::Letter | Class::Number)) => {
                self.word = Word::Numbers(character);
                false
            }
            (Word::Letters(_) | Word::Numbers(_), None) => {
                self.word = Word::Outside;
                false
            }
        }
    }
}

/// Counts a text.
#[must_use]
pub fn count(text: &str) -> Statistics {
    let mut counter = Counter::new();
    counter.feed(text);
    counter.finish()
}

/// The class of a character, ASCII's without the table.
fn class(character: char) -> Option<Class> {
    if character.is_ascii_alphabetic() {
        Some(Class::Letter)
    } else if character.is_ascii_digit() {
        Some(Class::Number)
    } else if character.is_ascii() {
        None
    } else {
        categories::class(character)
    }
}

/// Whether a character is white space as `g_unichar_isspace` says: tab,
/// line feed, form feed, carriage return, or a separator of the general
/// categories `Zs`, `Zl` and `Zp` (Unicode 16.0).
fn is_white(character: char) -> bool {
    matches!(
        character,
        '\t' | '\n' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// Whether a letter that follows another in a word of letters ends that
/// word and starts the next, by Pango's Japanese rule: it ends a word of
/// hiragana that is not hiragana, a word of katakana that is neither
/// katakana nor hiragana, and a word of Japanese that is not Japanese, or
/// of other letters that is. Pango's ranges stand as Pango writes them:
/// Japanese runs from U+2F00 to U+30FF, and its "kanji" are the Kangxi
/// radicals, U+2F00 to U+2FDF, not the CJK ideographs. Pango's clause for
/// a word of kanji is left out: the radicals are symbols, never a letter
/// of a word of letters, so the clause never holds.
fn ends_japanese_word(last: char, character: char) -> bool {
    let japanese = |letter: char| ('\u{2F00}'..='\u{30FF}').contains(&letter);
    let hiragana = |letter: char| ('\u{3040}'..='\u{309F}').contains(&letter);
    let katakana = |letter: char| ('\u{30A0}'..='\u{30FF}').contains(&letter);
    if !japanese(last) && !japanese(character) {
        return false;
    }
    (hiragana(last) && !hiragana(character))
        || (katakana(last) && !(katakana(character) || hiragana(character)))
        || (japanese(last) != japanese(character))
}
