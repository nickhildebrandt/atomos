// SPDX-License-Identifier: Apache-2.0

//! A text as it is matched: folded, each character of the folding with
//! the bonus its place in a word earns it, and the character of the text
//! that made it.
//!
//! The bonuses are fzf's (`src/algo/algo.go`, the shape of its version 2;
//! written anew here, not ported): what a character of the text is --
//! white space, a delimiter of a path or a list (`/ , : ; |`), another
//! character that is no part of a word, a lower-case or an upper-case
//! letter, another letter, a digit -- and what the one before it was,
//! decide how much a match that takes it earns, so that a match at the
//! start of a word ranks above one inside it:
//!
//! | Where | Bonus |
//! | --- | --- |
//! | the start of the text, or after white space | [`BOUNDARY_WHITE`] |
//! | after a delimiter | [`BOUNDARY_DELIMITER`] |
//! | after another character that is no part of a word (`_ - .` among them) | [`BOUNDARY`] |
//! | an upper-case letter after a lower-case one, a digit after a non-digit (camel case) | [`CAMEL`] |
//! | a character that is no part of a word | [`NON_WORD`] |
//!
//! The classes are taken from the text before it is folded, where case
//! still tells a word's start; a mark, and a default-ignorable code point
//! the folding drops, is passed over, as the folding removes it: the soft
//! hyphen in `"Bild\u{AD}schirm"` starts no word. A character that folds
//! to several -- `\u{DF}` to `ss` -- gives its bonus to the first of
//! them.

use crate::folding::folded_character;

/// The bonus at the start of the text and after white space.
pub(crate) const BOUNDARY_WHITE: i32 = 10;
/// The bonus after a delimiter of a path or a list.
pub(crate) const BOUNDARY_DELIMITER: i32 = 9;
/// The bonus after another character that is no part of a word.
pub(crate) const BOUNDARY: i32 = 8;
/// The bonus of a character that is no part of a word itself.
pub(crate) const NON_WORD: i32 = 8;
/// The bonus of camel case: an upper-case letter after a lower-case one,
/// or a digit after a character that is none.
pub(crate) const CAMEL: i32 = 7;

/// The most characters of a folded text that are matched: a text whose
/// folding is longer is matched by its first this many. Matching takes
/// work in proportion to a pattern's length times this.
pub const LONGEST_CANDIDATE: usize = 1024;

/// What a character of a text is, for the bonus of the one after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// White space.
    White,
    /// A delimiter of a path or a list: `/ , : ; |`.
    Delimiter,
    /// Another character that is no part of a word.
    NonWord,
    /// A lower-case letter.
    Lower,
    /// An upper-case or title-case letter.
    Upper,
    /// Another letter.
    Letter,
    /// A digit, or another numeric character.
    Number,
}

impl Class {
    /// The class of `character`.
    fn of(character: char) -> Self {
        if character.is_whitespace() {
            Self::White
        } else if matches!(character, '/' | ',' | ':' | ';' | '|') {
            Self::Delimiter
        } else if character.is_lowercase() {
            Self::Lower
        } else if character.is_uppercase() {
            Self::Upper
        } else if character.is_numeric() {
            Self::Number
        } else if character.is_alphabetic() {
            Self::Letter
        } else {
            Self::NonWord
        }
    }

    /// The bonus of a character of this class after one of `before`, in
    /// fzf's order: a word's start first, then camel case, then a
    /// character that is no part of a word.
    const fn bonus_after(self, before: Self) -> i32 {
        let word = !matches!(self, Self::White | Self::NonWord);
        match (before, self) {
            (Self::White, _) if word => BOUNDARY_WHITE,
            (Self::Delimiter, _) if word => BOUNDARY_DELIMITER,
            (Self::NonWord, _) if word => BOUNDARY,
            (Self::Lower, Self::Upper)
            | (Self::Lower | Self::Upper | Self::Letter, Self::Number) => CAMEL,
            (_, Self::NonWord | Self::Delimiter) => NON_WORD,
            (_, Self::White) => BOUNDARY_WHITE,
            _ => 0,
        }
    }
}

/// The bonus of the ASCII character `byte` of a text after `before`, the
/// one before it (none at the start): what [`Candidate::new`] gives it,
/// for a text of ASCII alone, whose folding is its lower case, character
/// for character.
pub(crate) fn ascii_bonus(byte: u8, before: Option<u8>) -> i32 {
    let before = before.map_or(Class::White, |before| Class::of(char::from(before)));
    Class::of(char::from(byte)).bonus_after(before)
}

/// A text as it is matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The folding, at most [`LONGEST_CANDIDATE`] characters of it.
    folded: Vec<char>,
    /// The bonus of each character of the folding.
    bonuses: Vec<i32>,
    /// Where in the text, in bytes, the character that made each character
    /// of the folding starts and ends.
    origins: Vec<(usize, usize)>,
}

impl Candidate {
    /// `text`, folded and marked with its words' starts.
    #[must_use]
    pub fn new(text: &str) -> Self {
        let mut candidate = Self {
            folded: Vec::with_capacity(text.len().min(LONGEST_CANDIDATE)),
            bonuses: Vec::with_capacity(text.len().min(LONGEST_CANDIDATE)),
            origins: Vec::with_capacity(text.len().min(LONGEST_CANDIDATE)),
        };
        let mut before = Class::White;
        for (at, character) in text.char_indices() {
            if candidate.folded.len() >= LONGEST_CANDIDATE {
                break;
            }
            let class = Class::of(character);
            let mut first = true;
            let origin = (at, at + character.len_utf8());
            folded_character(character, &mut |made| {
                if candidate.folded.len() < LONGEST_CANDIDATE {
                    candidate.folded.push(made);
                    candidate
                        .bonuses
                        .push(if first { class.bonus_after(before) } else { 0 });
                    candidate.origins.push(origin);
                    first = false;
                }
            });
            if !first {
                before = class;
            }
        }
        candidate
    }

    /// The folding, as characters.
    pub(crate) fn folded(&self) -> &[char] {
        &self.folded
    }

    /// The bonus of each character of the folding.
    pub(crate) fn bonuses(&self) -> &[i32] {
        &self.bonuses
    }

    /// Where in the text the character that made the folding's character
    /// at `index` starts and ends, in bytes.
    pub(crate) fn origin(&self, index: usize) -> (usize, usize) {
        self.origins[index]
    }

    /// How many characters the folding has that are matched.
    #[must_use]
    pub fn len(&self) -> usize {
        self.folded.len()
    }

    /// Whether nothing of the text is matched: it is empty, or all marks
    /// and default-ignorable code points.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.folded.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BOUNDARY, BOUNDARY_DELIMITER, BOUNDARY_WHITE, CAMEL, Candidate, LONGEST_CANDIDATE, NON_WORD,
    };

    #[test]
    fn a_word_s_start_earns_its_bonus_by_what_comes_before_it() {
        let candidate = Candidate::new("aB c/d_e1");
        assert_eq!(
            candidate.folded(),
            ['a', 'b', ' ', 'c', '/', 'd', '_', 'e', '1']
        );
        assert_eq!(
            candidate.bonuses(),
            [
                BOUNDARY_WHITE,
                CAMEL,
                BOUNDARY_WHITE,
                BOUNDARY_WHITE,
                NON_WORD,
                BOUNDARY_DELIMITER,
                NON_WORD,
                BOUNDARY,
                CAMEL,
            ]
        );
        // Inside a word, nothing; a letter of another script after a
        // letter, nothing; a capital after a capital, nothing; a
        // delimiter at a word's start, the start's bonus.
        assert_eq!(Candidate::new("ab").bonuses(), [BOUNDARY_WHITE, 0]);
        assert_eq!(Candidate::new("a\u{65E5}").bonuses(), [BOUNDARY_WHITE, 0]);
        assert_eq!(Candidate::new("AB").bonuses(), [BOUNDARY_WHITE, 0]);
        assert_eq!(Candidate::new("12").bonuses(), [BOUNDARY_WHITE, 0]);
        assert_eq!(
            Candidate::new("\u{65E5}1").bonuses(),
            [BOUNDARY_WHITE, CAMEL]
        );
        assert_eq!(
            Candidate::new(" /,x").bonuses(),
            [
                BOUNDARY_WHITE,
                BOUNDARY_WHITE,
                BOUNDARY_DELIMITER,
                BOUNDARY_DELIMITER
            ]
        );
    }

    #[test]
    fn a_character_that_folds_to_several_gives_its_bonus_to_the_first_and_a_mark_is_passed_over() {
        let candidate = Candidate::new("x \u{DF}e\u{301}B");
        assert_eq!(candidate.folded(), ['x', ' ', 's', 's', 'e', 'b']);
        assert_eq!(
            candidate.bonuses(),
            [BOUNDARY_WHITE, BOUNDARY_WHITE, BOUNDARY_WHITE, 0, 0, CAMEL]
        );
        // Each made by the character it came from, in bytes of the text.
        assert_eq!(candidate.origin(2), (2, 4));
        assert_eq!(candidate.origin(3), (2, 4));
        assert_eq!(candidate.origin(5), (7, 8));
        assert_eq!(candidate.len(), 6);
        assert!(!candidate.is_empty());
        assert!(Candidate::new("\u{301}").is_empty());
    }

    #[test]
    fn a_dropped_default_ignorable_code_point_is_passed_over_and_a_joiner_parts_words() {
        let hyphenated = Candidate::new("Bild\u{AD}schirm");
        assert_eq!(hyphenated.folded(), Candidate::new("bildschirm").folded());
        // The s after the soft hyphen is inside the word, made by the
        // character at its bytes.
        assert_eq!(hyphenated.bonuses()[4], 0);
        assert_eq!(hyphenated.origin(4), (6, 7));
        assert!(Candidate::new("\u{200B}\u{FE0F}").is_empty());
        // The zero-width space, Khmer's word separator, is dropped as every
        // other is: the word after it earns no word start's bonus.
        let khmer = Candidate::new("\u{1780}\u{200B}\u{1781}");
        assert_eq!(khmer.folded(), ['\u{1780}', '\u{1781}']);
        assert_eq!(khmer.bonuses(), [BOUNDARY_WHITE, 0]);
        // The non-joiner is kept, no part of a word: the Persian stem
        // after it earns a word's start.
        let persian = Candidate::new("\u{645}\u{6CC}\u{200C}\u{62E}");
        assert_eq!(
            persian.folded(),
            ['\u{645}', '\u{6CC}', '\u{200C}', '\u{62E}']
        );
        assert_eq!(persian.bonuses(), [BOUNDARY_WHITE, 0, NON_WORD, BOUNDARY]);
    }

    #[test]
    fn a_text_is_matched_by_its_first_characters_only() {
        let long = "a".repeat(LONGEST_CANDIDATE + 10);
        assert_eq!(Candidate::new(&long).len(), LONGEST_CANDIDATE);
        // A character that folds to several at the end is cut too.
        let edge = format!("{}\u{FB03}", "a".repeat(LONGEST_CANDIDATE - 1));
        assert_eq!(Candidate::new(&edge).len(), LONGEST_CANDIDATE);
    }
}
