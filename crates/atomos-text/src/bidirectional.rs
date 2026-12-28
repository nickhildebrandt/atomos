// SPDX-License-Identifier: Apache-2.0

//! What the Unicode Bidirectional Algorithm (UAX #9) reads of a character:
//! its `Bidi_Class`, and its `Bidi_Paired_Bracket` and
//! `Bidi_Paired_Bracket_Type` (rule BD16), of the tree's one version of
//! Unicode (decision 0205).
//!
//! unicode-bidi is atomos's one implementation of the algorithm, for the
//! user interface, and for the terminal once its own emulator replaces VTE
//! (design R27; REQ-TEXT-3). It is built without
//! its own table of classes, which is of Unicode 16, so that it runs only on
//! a data source it is given; its table of bracket pairs, of Unicode 16 too,
//! is compiled in still and answers for a source that gives no pairs of its
//! own. [`Properties`] is atomos's one source and gives both, reading
//! ICU4X's compiled data, which the crate's tests hold to the tree's
//! database for every code point: another source must give both as well,
//! and ICU4X's own glue to unicode-bidi, which gives the classes alone, is
//! refused (C-UNICODE-2).
//!
//! [`Paragraphs`] runs the algorithm on [`Properties`] and nothing else:
//! a text's paragraphs and their levels (rules P1 to I2), and each line's
//! runs in the order they are shown (L1 and L2), the user interface's one
//! way to it.

use std::ops::Range;

use icu_properties::CodePointMapData;
use icu_properties::props::{BidiClass, BidiMirroringGlyph, BidiPairedBracketType};
use unicode_bidi::data_source::{BidiDataSource, BidiMatchedOpeningBracket};
use unicode_bidi::{BidiInfo, Level, ParagraphInfo};

/// The bidirectional properties of every character: the data source of
/// unicode-bidi's algorithm (`BidiInfo::new_with_data_source` and its
/// kin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Properties;

impl BidiDataSource for Properties {
    /// A character's class, ICU4X's value by unicode-bidi's name for it:
    /// this crate's own mapping, as ICU4X's glue would make its map a
    /// second source (C-UNICODE-2).
    fn bidi_class(&self, character: char) -> unicode_bidi::BidiClass {
        use unicode_bidi::BidiClass as Class;
        match CodePointMapData::<BidiClass>::new().get(character) {
            BidiClass::RightToLeft => Class::R,
            BidiClass::ArabicLetter => Class::AL,
            BidiClass::EuropeanNumber => Class::EN,
            BidiClass::EuropeanSeparator => Class::ES,
            BidiClass::EuropeanTerminator => Class::ET,
            BidiClass::ArabicNumber => Class::AN,
            BidiClass::CommonSeparator => Class::CS,
            BidiClass::NonspacingMark => Class::NSM,
            BidiClass::BoundaryNeutral => Class::BN,
            BidiClass::ParagraphSeparator => Class::B,
            BidiClass::SegmentSeparator => Class::S,
            BidiClass::WhiteSpace => Class::WS,
            BidiClass::OtherNeutral => Class::ON,
            BidiClass::LeftToRightEmbedding => Class::LRE,
            BidiClass::LeftToRightOverride => Class::LRO,
            BidiClass::RightToLeftEmbedding => Class::RLE,
            BidiClass::RightToLeftOverride => Class::RLO,
            BidiClass::PopDirectionalFormat => Class::PDF,
            BidiClass::LeftToRightIsolate => Class::LRI,
            BidiClass::RightToLeftIsolate => Class::RLI,
            BidiClass::FirstStrongIsolate => Class::FSI,
            BidiClass::PopDirectionalIsolate => Class::PDI,
            // Left_To_Right, and any value ICU4X may add: the tests'
            // comparison over every code point says which.
            _ => Class::L,
        }
    }

    /// A bracket's pair by its opening bracket, as rule BD16 compares
    /// pairs: canonically equivalent brackets alike, so U+2329 and U+232A
    /// pair as U+3008 and U+3009 do.
    fn bidi_matched_opening_bracket(&self, character: char) -> Option<BidiMatchedOpeningBracket> {
        let glyph = CodePointMapData::<BidiMirroringGlyph>::new().get(character);
        let (opening, is_open) = match glyph.paired_bracket_type {
            BidiPairedBracketType::Open => (character, true),
            BidiPairedBracketType::Close => (glyph.mirroring_glyph?, false),
            _ => return None,
        };
        Some(BidiMatchedOpeningBracket {
            opening: canonical(opening),
            is_open,
        })
    }
}

/// The direction a paragraph is set in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Left to right, embedding level 0.
    LeftToRight,
    /// Right to left, embedding level 1.
    RightToLeft,
}

/// A paragraph of a text (UAX #9, P1): its bytes, its separator among
/// them, and its embedding level.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Paragraph {
    /// Its bytes in the text.
    pub range: Range<usize>,
    /// Its embedding level: even left to right, odd right to left.
    pub level: u8,
}

impl Paragraph {
    /// Whether it is set right to left.
    #[must_use]
    pub fn is_right_to_left(&self) -> bool {
        self.level % 2 == 1
    }
}

/// A run of a line: bytes of one embedding level, which a line shows
/// left to right in the order of its runs, each run of an odd level
/// mirrored, its characters right to left.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Run {
    /// Its bytes in the text.
    pub range: Range<usize>,
    /// Its embedding level, after rule L1.
    pub level: u8,
}

impl Run {
    /// Whether its characters are shown right to left.
    #[must_use]
    pub fn is_right_to_left(&self) -> bool {
        self.level % 2 == 1
    }
}

/// A text's paragraphs and the embedding level of each of its characters,
/// resolved by the Unicode Bidirectional Algorithm (UAX #9, rules P1 to
/// I2) on [`Properties`].
#[derive(Debug)]
pub struct Paragraphs<'text> {
    /// unicode-bidi's resolution.
    info: BidiInfo<'text>,
}

impl<'text> Paragraphs<'text> {
    /// The paragraphs of `text`, each set in `direction`, or, without one,
    /// in the direction of its first strong character, left to right where
    /// it has none (P2, P3).
    #[must_use]
    pub fn new(text: &'text str, direction: Option<Direction>) -> Self {
        let level = direction.map(|direction| match direction {
            Direction::LeftToRight => Level::ltr(),
            Direction::RightToLeft => Level::rtl(),
        });
        Self {
            info: BidiInfo::new_with_data_source(&Properties, text, level),
        }
    }

    /// The paragraphs, in order; none for an empty text.
    #[must_use]
    pub fn paragraphs(&self) -> Vec<Paragraph> {
        self.info
            .paragraphs
            .iter()
            .map(|paragraph| Paragraph {
                range: paragraph.range.clone(),
                level: paragraph.level.number(),
            })
            .collect()
    }

    /// The runs of the line `line`, in the order they are shown, left to
    /// right, with the levels of rule L1 (trailing white space and
    /// separators at the paragraph's level): a line is laid out within one
    /// paragraph, so a range that runs past the end of the paragraph it
    /// begins in is taken to that end, and one that begins or ends inside
    /// a character to that character's start. An empty line has no runs.
    #[must_use]
    pub fn line(&self, line: Range<usize>) -> Vec<Run> {
        let text = self.info.text;
        let start = text.floor_char_boundary(line.start);
        let Some(paragraph) = self
            .info
            .paragraphs
            .iter()
            .find(|paragraph| paragraph.range.contains(&start))
        else {
            return Vec::new();
        };
        let end = text.floor_char_boundary(line.end.min(paragraph.range.end));
        if end <= start {
            return Vec::new();
        }
        let line = start..end;
        let (levels, runs) = self.info.visual_runs(
            &ParagraphInfo {
                range: paragraph.range.clone(),
                level: paragraph.level,
            },
            line,
        );
        runs.into_iter()
            .map(|run| Run {
                level: levels[run.start].number(),
                range: run,
            })
            .collect()
    }
}

/// `bracket`, or the one character its canonical decomposition is where it
/// has one: the form unicode-bidi compares a pair's opening brackets in.
fn canonical(bracket: char) -> char {
    let mut single = None;
    let mut several = false;
    unicode_normalization::char::decompose_canonical(bracket, |part| {
        several |= single.replace(part).is_some();
    });
    if several {
        bracket
    } else {
        single.unwrap_or(bracket)
    }
}

#[cfg(test)]
mod tests {
    use super::canonical;

    /// Verifies: REQ-TEXT-2. Technique: partition (a bracket that is its
    /// own canonical form, one canonically equivalent to another, and a
    /// character that decomposes into two). Oracle: specification (UAX
    /// #44's canonical decompositions; UAX #9, BD16).
    #[test]
    fn a_bracket_is_compared_in_its_canonical_form() {
        assert_eq!(canonical('('), '(');
        assert_eq!(canonical('\u{2329}'), '\u{3008}');
        assert_eq!(
            canonical('\u{e9}'),
            '\u{e9}',
            "a character of two parts is kept: no bracket is one"
        );
    }
}
