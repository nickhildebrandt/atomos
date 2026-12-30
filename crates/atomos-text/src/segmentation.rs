// SPDX-License-Identifier: Apache-2.0

//! Where a text may be broken, and what its units are: the opportunities
//! of a line to end (UAX #14), and the text's graphemes, words and
//! sentences (UAX #29), of the tree's one version of Unicode (decision
//! 0205), by ICU4X's segmenters on their compiled data (decision 0397).
//!
//! The rules are ICU4X's `neo` machines, the only ones of Unicode 18.0.0
//! (its stable line segmenter follows UAX #14 of 15.1.0): they pass every
//! case of Unicode's `LineBreakTest.txt`, `GraphemeBreakTest.txt`,
//! `WordBreakTest.txt` and `SentenceBreakTest.txt` of the tree's version,
//! which this crate's tests hold outside the runs the dictionaries break,
//! where three cases of `LineBreakTest.txt` come out otherwise (decision
//! 0426). Thai, Lao, Khmer and Burmese write no space between their words,
//! and their characters are of the line breaking class `SA`, which
//! UAX #14's rule LB1 leaves to "criteria outside the scope of this
//! algorithm": a run of them is broken between its words by ICU's
//! dictionaries of the four languages, as ICU4C breaks them -- not by
//! ICU4X's LSTM model, which is a third of the size but about a hundredth
//! of the speed, and less exact on ICU4C's own cases of the three other
//! languages (decision 0426, its measurements).
//!
//! Two rules of this module's own, each where the libraries leave the
//! choice to an implementation or fall short of it:
//!
//! - **The dictionary breaks one run at a time.** UAX #14's rules break
//!   the whole text, with no dictionary; each run of class `SA` of one
//!   script is then given to the dictionary alone, and its breaks within
//!   the run are taken. ICU4X 2.4's breaker, given the whole text, hands
//!   only the first run it meets in one step to the dictionary: it leaves
//!   unbroken a run its rules reach without a break -- Thai after a Thai
//!   digit -- and can give one offset twice.
//! - **A word of Thai, Lao, Khmer or Burmese is what a line may not
//!   split.** UAX #29 parts every grapheme of those scripts; within a run
//!   of class `SA` of one script a word ends where the dictionary lets a
//!   line end, so that moving by words, selecting a word and breaking a
//!   line agree. ICU4X's own word segmenter with dictionaries would load
//!   the dictionary of Chinese and Japanese with them, about two mebibytes
//!   in every program, which no word of this module reads: a word of those
//!   scripts is UAX #29's, a character of Han each, as GTK's is.
//!
//! The dictionary ends each word on a grapheme's boundary, so that no line
//! within a run of class `SA` ends inside a grapheme, as Pango's breaker
//! holds ("if it's not a grapheme boundary, it's not a line break
//! either"). UAX #14 and UAX #29 themselves place a few boundaries inside
//! a grapheme -- a line after a space before a combining mark, a word
//! after `U+0600 ARABIC NUMBER SIGN`, which a grapheme joins to what
//! follows it -- which their conformance tests hold; they stand, where
//! Pango drops a line's.

use std::ops::Range;

use icu_properties::CodePointMapData;
use icu_properties::props::{LineBreak, Script};
use icu_segmenter::options::{
    LineBreakOptions, SentenceBreakInvariantOptions, WordBreakInvariantOptions, WordType,
};
use icu_segmenter::{
    GraphemeClusterSegmenter, LineSegmenter, LineSegmenterBorrowed, SentenceSegmenter,
    WordSegmenter, WordSegmenterBorrowed,
};

/// How a line ends at an opportunity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Break {
    /// It must end there: after a line or paragraph separator, a carriage
    /// return, a line feed or a next line, and at the text's end (UAX #14,
    /// LB3 to LB5).
    Mandatory,
    /// It may end there.
    Allowed,
}

/// A place a line may end: before the byte at `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Opportunity {
    /// The byte offset in the text, on a character's start, or its end.
    pub offset: usize,
    /// Whether the line must end there.
    pub kind: Break,
}

/// UAX #14 of the tree's version, strict as UAX #14 itself is, with no
/// tailoring of a locale, and no dictionary: LB1 resolves the characters
/// of class `SA` to `AL` and `CM`, so that no run of them is broken.
fn rules() -> LineSegmenterBorrowed<'static> {
    LineSegmenter::new_neo_for_non_complex_scripts(LineBreakOptions::default())
}

/// UAX #29's word rules of the tree's version, with no tailoring of a
/// locale and no dictionary.
fn word_rules() -> WordSegmenterBorrowed<'static> {
    WordSegmenter::new_neo_for_non_complex_scripts(WordBreakInvariantOptions::default())
}

/// The same rules with the dictionaries of Thai, Lao, Khmer and Burmese,
/// given one run of class `SA` at a time: ICU4X 2.4's breaker hands only
/// the first such run it meets in one step to the dictionary, and leaves
/// unbroken a run its rules reach without a break, as one after a Thai
/// digit (`U+0E51`, class `NU`, LB23).
fn dictionary() -> LineSegmenterBorrowed<'static> {
    let mut segmenter = rules();
    segmenter.load_dictionary();
    segmenter
}

/// The script whose dictionary a run of `character` goes to, if it is of
/// class `SA`: its own (decision 0426).
fn unspaced_script(character: char) -> Option<Script> {
    written_without_spaces(character).then(|| CodePointMapData::<Script>::new().get(character))
}

/// The runs of class `SA` in `text`, as byte ranges, in order, each of
/// one script: ICU4X's breaker gives a dictionary the run of one script.
fn unspaced_runs(text: &str) -> Vec<Range<usize>> {
    let mut runs = Vec::new();
    let mut open: Option<(usize, Script)> = None;
    for (offset, character) in text.char_indices() {
        let unspaced = unspaced_script(character);
        match (open, unspaced) {
            (Some((_, script)), Some(now)) if script == now => {}
            _ => {
                if let Some((from, _)) = open {
                    runs.push(from..offset);
                }
                open = unspaced.map(|script| (offset, script));
            }
        }
    }
    if let Some((from, _)) = open {
        runs.push(from..text.len());
    }
    runs
}

/// The breaks of the dictionaries in `text`, in order: within each run of
/// class `SA` of one script, where its dictionary ends a word; and between
/// two such runs of two scripts that touch, where UAX #29 parts two words.
fn dictionary_breaks(text: &str) -> Vec<usize> {
    let runs = unspaced_runs(text);
    let mut found = Vec::new();
    if runs.is_empty() {
        return found;
    }
    let dictionary = dictionary();
    let mut previous: Option<Range<usize>> = None;
    for run in runs {
        if let Some(before) = previous.filter(|before| before.end == run.start) {
            let seam = run.start - before.start;
            if word_rules()
                .segment_str(&text[before.start..run.end])
                .any(|offset| offset == seam)
            {
                found.push(run.start);
            }
        }
        found.extend(
            dictionary
                .segment_str(&text[run.clone()])
                .map(|offset| run.start + offset)
                .filter(|&offset| run.start < offset && offset < run.end),
        );
        previous = Some(run);
    }
    found
}

/// Every place a line of `text` may end, in order: none at its start
/// (UAX #14, LB2), the last at its end, mandatory (LB3); none for an empty
/// text. Within a run of class `SA` of one script they are the
/// dictionary's, each a grapheme's boundary, as the dictionary ends each
/// word on one, and between two such runs of two scripts where UAX #29
/// parts two words; elsewhere UAX #14's.
#[must_use]
pub fn line_breaks(text: &str) -> Vec<Opportunity> {
    let mut found = Vec::new();
    let mut breaks = rules().segment_str(text);
    while let Some(offset) = breaks.next() {
        if offset == 0 || inside_run(text, offset) {
            continue;
        }
        let kind = if breaks.is_mandatory() {
            Break::Mandatory
        } else {
            Break::Allowed
        };
        found.push(Opportunity { offset, kind });
    }
    let dictionary = dictionary_breaks(text);
    if dictionary.is_empty() {
        return found;
    }
    found.extend(dictionary.into_iter().map(|offset| Opportunity {
        offset,
        kind: Break::Allowed,
    }));
    // Stable: where the rules break at a seam too, their kind is kept.
    found.sort_by_key(|opportunity| opportunity.offset);
    found.dedup_by_key(|opportunity| opportunity.offset);
    found
}

/// The boundaries of one kind of unit in a text -- its graphemes or its
/// sentences -- in order: its start and its end among them, so that an
/// empty text has the one boundary 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boundaries {
    /// The byte offsets, strictly ascending, the first 0 and the last the
    /// text's length.
    offsets: Vec<usize>,
}

impl Boundaries {
    /// The byte offsets, strictly ascending, the first 0 and the last the
    /// text's length.
    #[must_use]
    pub fn offsets(&self) -> &[usize] {
        &self.offsets
    }

    /// Whether a unit begins or ends at `offset`.
    #[must_use]
    pub fn contains(&self, offset: usize) -> bool {
        self.offsets.binary_search(&offset).is_ok()
    }

    /// The first boundary after `offset`, none at or past the text's end:
    /// where a caret moving forward by one unit lands.
    #[must_use]
    pub fn following(&self, offset: usize) -> Option<usize> {
        let after = self.offsets.partition_point(|&boundary| boundary <= offset);
        self.offsets.get(after).copied()
    }

    /// The last boundary before `offset`, none at the text's start: where a
    /// caret moving backward by one unit lands.
    #[must_use]
    pub fn preceding(&self, offset: usize) -> Option<usize> {
        let before = self.offsets.partition_point(|&boundary| boundary < offset);
        before
            .checked_sub(1)
            .and_then(|at| self.offsets.get(at).copied())
    }
}

/// The boundaries of `text`'s extended grapheme clusters (UAX #29), the
/// units a caret moves by and a deletion takes whole.
#[must_use]
pub fn graphemes(text: &str) -> Boundaries {
    Boundaries {
        offsets: GraphemeClusterSegmenter::new_neo()
            .segment_str(text)
            .collect(),
    }
}

/// The boundaries of `text`'s sentences (UAX #29), with no tailoring of a
/// locale.
#[must_use]
pub fn sentences(text: &str) -> Boundaries {
    Boundaries {
        offsets: SentenceSegmenter::new_neo(SentenceBreakInvariantOptions::default())
            .segment_str(text)
            .collect(),
    }
}

/// What a word holds, as UAX #29 tells word-like segments from the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Content {
    /// Letters, of any script, ideographs among them.
    Letters,
    /// A number.
    Number,
    /// Neither: spaces, punctuation, symbols.
    Other,
}

/// A segment of a text between two word boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Word {
    /// Its bytes in the text.
    pub range: Range<usize>,
    /// What it holds.
    pub content: Content,
}

impl Word {
    /// Whether it is a word, letters or a number, rather than what stands
    /// between words: what moving and selecting by words take.
    #[must_use]
    pub fn is_word_like(&self) -> bool {
        self.content != Content::Other
    }
}

/// Whether `character` is of the line breaking class `SA`, written
/// without spaces between its words.
fn written_without_spaces(character: char) -> bool {
    CodePointMapData::<LineBreak>::new().get(character) == LineBreak::ComplexContext
}

/// Whether `offset` lies inside a run of class `SA` of one script, which
/// the dictionary breaks: the characters on both its sides are of it.
fn inside_run(text: &str, offset: usize) -> bool {
    let before = text[..offset].chars().next_back().and_then(unspaced_script);
    let after = text[offset..].chars().next().and_then(unspaced_script);
    before.is_some() && before == after
}

/// The words of `text` and what stands between them, in order: UAX #29,
/// but that within a run of class `SA` of one script they part where the
/// dictionary lets a line end, a word of letters each. They cover the text
/// without a gap; an empty text has none.
#[must_use]
pub fn words(text: &str) -> Vec<Word> {
    let mut dictionary = dictionary_breaks(text)
        .into_iter()
        .filter(|&offset| inside_run(text, offset))
        .peekable();
    let mut found: Vec<Word> = Vec::new();
    let mut start = 0;
    let rules = word_rules().segment_str(text).iter_with_word_type();
    for (offset, kind) in rules {
        if offset == 0 || inside_run(text, offset) {
            continue;
        }
        while let Some(within) = dictionary.next_if(|&within| within < offset) {
            found.push(Word {
                range: start..within,
                content: Content::Letters,
            });
            start = within;
        }
        let unspaced = text[start..]
            .chars()
            .next()
            .is_some_and(written_without_spaces);
        let content = match kind {
            _ if unspaced => Content::Letters,
            WordType::Letter => Content::Letters,
            WordType::Number => Content::Number,
            _ => Content::Other,
        };
        found.push(Word {
            range: start..offset,
            content,
        });
        start = offset;
    }
    found
}
