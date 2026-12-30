// SPDX-License-Identifier: MIT OR Apache-2.0

//! How many columns a character, and a text, take on a terminal.
//!
//! The columns are the Unicode Character Database's, by the rules glibc's
//! `wcwidth(3)` follows, in a table generated from the database's files
//! ([`table`]), and never measured narrower than a terminal draws them: a
//! line measured too narrow would be wrapped by the terminal where it was
//! laid out to fit, while one measured a column too wide only ends a column
//! early.
//!
//! - **None**: a control, which draws nothing; a combining or enclosing mark
//!   (General Category `Mn`, `Me`); a format character (`Cf`) that is
//!   default ignorable (`Default_Ignorable_Code_Point`), but the soft hyphen,
//!   which is drawn -- a format character that is not, a prepended
//!   concatenation mark or an interlinear annotation, takes one; and the
//!   Hangul jamo vowels and final consonants (Hangul Syllable Type `V` and
//!   `T`), drawn inside the syllable their initial begins.
//! - **Two**: East Asian Width `W` (wide) and `F` (full width), and every
//!   character of emoji presentation (`Emoji_Presentation`), the regional
//!   indicators among them, which East Asian Width calls narrow.
//! - **One**: every other character, unassigned ones among them, as East
//!   Asian Width's default `N` has it, and its ambiguous ones, as a terminal
//!   outside East Asia draws them.
//!
//! In a text, an emoji of text presentation followed by VARIATION
//! SELECTOR-16, U+FE0F, which asks for it as an emoji, takes two
//! ([`width`]).

mod table;

use std::cmp::Ordering;

/// The version of the Unicode Character Database the table is generated
/// from.
pub const UNICODE_VERSION: &str = table::VERSION;

/// VARIATION SELECTOR-16: the character before it is drawn as an emoji.
const EMOJI_PRESENTATION_SELECTOR: char = '\u{fe0f}';

/// How many columns `character` takes standing alone: none, one or two.
#[must_use]
pub fn columns(character: char) -> usize {
    match character {
        ' '..='~' => 1,
        '\u{0}'..='\u{1f}' | '\u{7f}' => 0,
        _ => table::RANGES
            .binary_search_by(|&(first, last, _)| placed(first, last, character))
            .map_or(1, |at| usize::from(table::RANGES[at].2)),
    }
}

/// Whether `character` is an emoji a terminal draws as text, in one
/// column, unless VARIATION SELECTOR-16 follows it.
fn text_emoji(character: char) -> bool {
    table::TEXT_EMOJI
        .binary_search_by(|&(first, last)| placed(first, last, character))
        .is_ok()
}

/// Where the range from `first` to `last` stands from `character`: wholly
/// before it, wholly after it, or holding it.
fn placed(first: char, last: char, character: char) -> Ordering {
    if last < character {
        Ordering::Less
    } else if first > character {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// How many columns `text` takes: its characters' ([`columns`]), and one
/// more for each emoji of text presentation that VARIATION SELECTOR-16
/// asks to be drawn as an emoji.
#[must_use]
pub fn width(text: &str) -> usize {
    advances(text).map(|(_, columns)| columns).sum()
}

/// Each character of `text` with the columns it adds where it stands: its
/// own, and for VARIATION SELECTOR-16 after an emoji of text presentation,
/// the column that makes the emoji two wide.
#[must_use]
pub fn advances(text: &str) -> Advances<'_> {
    Advances {
        characters: text.chars(),
        before: None,
    }
}

/// The characters of a text with the columns each adds ([`advances`]).
#[derive(Debug, Clone)]
pub struct Advances<'a> {
    characters: std::str::Chars<'a>,
    /// The character before, which VARIATION SELECTOR-16 widens.
    before: Option<char>,
}

impl Iterator for Advances<'_> {
    type Item = (char, usize);

    fn next(&mut self) -> Option<(char, usize)> {
        let character = self.characters.next()?;
        let added = if character == EMOJI_PRESENTATION_SELECTOR {
            usize::from(self.before.is_some_and(text_emoji))
        } else {
            columns(character)
        };
        self.before = Some(character);
        Some((character, added))
    }
}

#[cfg(test)]
mod tests {
    use super::{advances, columns, width};

    /// Verifies: REQ-OUT-3. Technique: partition, boundary. Oracle:
    /// specification (the Unicode Character Database 18.0.0's properties of
    /// each character, as the rules of this module read them).
    #[test]
    fn each_class_of_character_takes_its_columns() {
        for (character, wide, why) in [
            ('a', 1, "ASCII"),
            (' ', 1, "the space"),
            ('\u{0}', 0, "a C0 control"),
            ('\u{7f}', 0, "DELETE"),
            ('\u{85}', 0, "a C1 control, General Category Cc"),
            ('\u{e9}', 1, "a Latin letter"),
            ('\u{300}', 0, "a combining mark, Mn"),
            ('\u{20dd}', 0, "an enclosing mark, Me"),
            ('\u{200b}', 0, "a format character, Cf"),
            ('\u{ad}', 1, "the soft hyphen, Cf but drawn"),
            ('\u{600}', 1, "a prepended concatenation mark, Cf but drawn"),
            (
                '\u{fff9}',
                1,
                "an interlinear annotation, Cf not default ignorable",
            ),
            (
                '\u{3164}',
                2,
                "HANGUL FILLER, default ignorable but a letter, W",
            ),
            ('\u{1100}', 2, "a Hangul initial, W"),
            ('\u{1160}', 0, "a Hangul vowel, V"),
            ('\u{11a8}', 0, "a Hangul final consonant, T"),
            ('\u{ac00}', 2, "a Hangul syllable, W"),
            ('\u{4e00}', 2, "a CJK ideograph, W"),
            ('\u{ff21}', 2, "a full-width letter, F"),
            ('\u{ff61}', 1, "a half-width katakana, H"),
            ('\u{3099}', 0, "a combining kana mark, Mn though W"),
            ('\u{231a}', 2, "WATCH, an emoji of emoji presentation"),
            ('\u{1f680}', 2, "ROCKET"),
            ('\u{1fa70}', 2, "BALLET SHOES"),
            (
                '\u{1f1e6}',
                2,
                "a regional indicator, N but of emoji presentation",
            ),
            (
                '\u{2764}',
                1,
                "HEAVY BLACK HEART, an emoji of text presentation",
            ),
            ('\u{2713}', 1, "CHECK MARK, no emoji"),
            (
                '\u{3fffd}',
                2,
                "the last of the third plane, reserved and W",
            ),
            ('\u{40000}', 1, "the fourth plane, unassigned and N"),
            ('\u{10ffff}', 1, "the last scalar value"),
        ] {
            assert_eq!(columns(character), wide, "{why}: {character:?}");
        }
    }

    /// Verifies: REQ-OUT-3. Technique: partition. Oracle: specification
    /// (Unicode Technical Standard #51, an emoji presentation sequence).
    #[test]
    fn a_text_emoji_asked_as_an_emoji_takes_two_and_nothing_else_is_widened() {
        assert_eq!(width("\u{2764}\u{fe0f}"), 2, "a heart asked as an emoji");
        assert_eq!(width("#\u{fe0f}\u{20e3}"), 2, "a keycap");
        assert_eq!(width("\u{231a}\u{fe0f}"), 2, "already an emoji");
        assert_eq!(width("a\u{fe0f}"), 1, "no emoji to ask for");
        assert_eq!(width("\u{fe0f}"), 0, "nothing before it");
        assert_eq!(
            advances("\u{2764}\u{fe0f}").collect::<Vec<_>>(),
            [('\u{2764}', 1), ('\u{fe0f}', 1)]
        );
    }

    /// Verifies: REQ-OUT-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_s_width_is_its_characters_columns() {
        assert_eq!(width(""), 0);
        assert_eq!(width("plain"), 5);
        assert_eq!(width("e\u{301}t\u{e9}"), 3);
        assert_eq!(width("\u{65e5}\u{672c}"), 4);
        assert_eq!(width("\u{1f4e6} box"), 6);
    }
}
