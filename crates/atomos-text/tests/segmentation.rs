// SPDX-License-Identifier: Apache-2.0

//! The segmentation of `atomos_text::segmentation` held to Unicode's own
//! conformance files of the tree's version -- `LineBreakTest.txt`,
//! `GraphemeBreakTest.txt`, `WordBreakTest.txt` and
//! `SentenceBreakTest.txt` of 18.0.0, which the database
//! `atomos-terminal-text` carries holds to their SHA-256 -- every case
//! read and checked, its failures said together; to the cases of ICU's
//! dictionaries of Thai, Lao, Khmer and Burmese, ICU4X's own and ICU4C's;
//! and its properties held over every text of two characters of a
//! character of each value of the properties the rules read, and over
//! every text of up to three characters of a smaller pool of the classes
//! that meet most in their rules.

mod common;

use std::collections::BTreeSet;

use atomos_text::segmentation::{
    Break, Content, Opportunity, Word, graphemes, line_breaks, sentences, words,
};
use icu_properties::CodePointMapData;
use icu_properties::props::{LineBreak, Script};

use common::database;

/// A case of a conformance file: its line, its text, and the boundaries
/// it marks with DIVISION SIGN, the text's start left out.
struct Case {
    /// Its line in the file, from one.
    line: usize,
    /// The text, of the code points it names.
    text: String,
    /// The byte offsets of its boundaries, ascending, none at 0.
    boundaries: Vec<usize>,
}

/// Every case of a conformance file: a line of code points in hexadecimal
/// with DIVISION SIGN where a boundary is and MULTIPLICATION SIGN where
/// none is, before its comment.
fn cases(file: &str) -> Vec<Case> {
    let mut found = Vec::new();
    for (index, line) in database(file).lines().enumerate() {
        let data = line.split('#').next().unwrap_or_default().trim();
        if data.is_empty() {
            continue;
        }
        let mut text = String::new();
        let mut boundaries = Vec::new();
        for token in data.split_whitespace() {
            match token {
                "\u{f7}" => boundaries.push(text.len()),
                "\u{d7}" => {}
                code => text.push(character(code)),
            }
        }
        boundaries.retain(|&boundary| boundary != 0);
        found.push(Case {
            line: index + 1,
            text,
            boundaries,
        });
    }
    found
}

/// The character a code point in hexadecimal names.
fn character(code: &str) -> char {
    u32::from_str_radix(code, 16)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or_else(|| panic!("a character: {code}"))
}

/// Whether `character` is of the line breaking class `SA`.
fn unspaced(character: char) -> bool {
    CodePointMapData::<LineBreak>::new().get(character) == LineBreak::ComplexContext
}

/// The script of `character` if it is of class `SA`.
fn unspaced_script(character: char) -> Option<Script> {
    unspaced(character).then(|| CodePointMapData::<Script>::new().get(character))
}

/// Whether the characters on both sides of `offset` in `text` are of
/// class `SA` and of one script: inside a run the dictionary breaks.
fn inside_run(text: &str, offset: usize) -> bool {
    let before = text[..offset].chars().next_back().and_then(unspaced_script);
    let after = text[offset..].chars().next().and_then(unspaced_script);
    before.is_some() && before == after
}

/// Whether the characters on both sides of `offset` in `text` are of
/// class `SA`, of one script or two: where LB1 leaves a line's end to the
/// dictionaries.
fn between_unspaced(text: &str, offset: usize) -> bool {
    text[..offset].chars().next_back().is_some_and(unspaced)
        && text[offset..].chars().next().is_some_and(unspaced)
}

/// The offsets of `opportunities`.
fn offsets(opportunities: &[Opportunity]) -> Vec<usize> {
    opportunities
        .iter()
        .map(|opportunity| opportunity.offset)
        .collect()
}

/// The boundaries of `words`, the text's start left out.
fn word_ends(words: &[Word]) -> Vec<usize> {
    words.iter().map(|word| word.range.end).collect()
}

/// The cases of `file` whose boundaries by `segment` are not the case's,
/// where `judged` says an offset counts: each by its line, its code
/// points, and both lists.
fn failures(
    file: &str,
    segment: &dyn Fn(&str) -> Vec<usize>,
    judged: &dyn Fn(&str, usize) -> bool,
) -> (usize, Vec<String>) {
    let all = cases(file);
    let mut failed = Vec::new();
    for case in &all {
        let keep = |offsets: &[usize]| -> Vec<usize> {
            offsets
                .iter()
                .copied()
                .filter(|&offset| judged(&case.text, offset))
                .collect()
        };
        let found = keep(&segment(&case.text));
        let expected = keep(&case.boundaries);
        if found != expected {
            let codes: Vec<String> = case
                .text
                .chars()
                .map(|character| format!("{:04X}", u32::from(character)))
                .collect();
            failed.push(format!(
                "line {}: {} expected {expected:?} found {found:?}",
                case.line,
                codes.join(" ")
            ));
        }
    }
    (all.len(), failed)
}

/// Verifies: REQ-TEXT-4. Technique: exhaustive (every case of Unicode's
/// file of the tree's version). Oracle: specification (UAX #14 18.0.0,
/// `LineBreakTest.txt`): every opportunity but between two characters of
/// class `SA` is the file's; between two they are the dictionaries' (LB1).
#[test]
fn every_case_of_unicode_s_line_break_test_holds_outside_the_runs_the_dictionary_breaks() {
    let (count, failed) = failures(
        "LineBreakTest.txt",
        &|text| offsets(&line_breaks(text)),
        &|text, offset| !between_unspaced(text, offset),
    );
    assert_eq!(count, 19_346, "the cases of LineBreakTest 18.0.0");
    assert_eq!(failed, Vec::<String>::new());
}

/// Verifies: REQ-TEXT-4. Technique: decision-table (the class of the
/// character before each opportunity, and the text's end). Oracle:
/// specification (UAX #14, LD7 and LB3 to LB5): a line must end after a
/// mandatory break's character and at the end of the text, and may
/// elsewhere.
#[test]
fn a_line_must_end_after_a_separator_and_at_the_text_s_end_and_nowhere_else() {
    let mut checked = 0;
    for case in cases("LineBreakTest.txt") {
        for opportunity in line_breaks(&case.text) {
            let before = case.text[..opportunity.offset].chars().next_back();
            let separator = before.is_some_and(|character| {
                matches!(
                    CodePointMapData::<LineBreak>::new().get(character),
                    LineBreak::MandatoryBreak
                        | LineBreak::CarriageReturn
                        | LineBreak::LineFeed
                        | LineBreak::NextLine
                )
            });
            let mandatory = separator || opportunity.offset == case.text.len();
            assert_eq!(
                opportunity.kind,
                if mandatory {
                    Break::Mandatory
                } else {
                    Break::Allowed
                },
                "line {} at {}",
                case.line,
                opportunity.offset
            );
            checked += 1;
        }
    }
    assert!(
        checked > 19_346,
        "an opportunity at least at each case's end"
    );
}

/// Verifies: REQ-TEXT-5. Technique: exhaustive (every case). Oracle:
/// specification (UAX #29 18.0.0, `GraphemeBreakTest.txt`).
#[test]
fn every_case_of_unicode_s_grapheme_break_test_holds() {
    let (count, failed) = failures(
        "GraphemeBreakTest.txt",
        &|text| graphemes(text).offsets()[1..].to_vec(),
        &|_, _| true,
    );
    assert_eq!(count, 853, "the cases of GraphemeBreakTest 18.0.0");
    assert_eq!(failed, Vec::<String>::new());
}

/// Verifies: REQ-TEXT-5. Technique: exhaustive (every case). Oracle:
/// specification (UAX #29 18.0.0, `WordBreakTest.txt`): every boundary
/// outside a run of class `SA` of one script, where the dictionary parts
/// words, is the file's.
#[test]
fn every_case_of_unicode_s_word_break_test_holds_outside_the_runs_the_dictionary_breaks() {
    let (count, failed) = failures(
        "WordBreakTest.txt",
        &|text| word_ends(&words(text)),
        &|text, offset| !inside_run(text, offset),
    );
    assert_eq!(count, 1_944, "the cases of WordBreakTest 18.0.0");
    assert_eq!(failed, Vec::<String>::new());
}

/// Verifies: REQ-TEXT-5. Technique: exhaustive (every case). Oracle:
/// specification (UAX #29 18.0.0, `SentenceBreakTest.txt`).
#[test]
fn every_case_of_unicode_s_sentence_break_test_holds() {
    let (count, failed) = failures(
        "SentenceBreakTest.txt",
        &|text| sentences(text).offsets()[1..].to_vec(),
        &|_, _| true,
    );
    assert_eq!(count, 512, "the cases of SentenceBreakTest 18.0.0");
    assert_eq!(failed, Vec::<String>::new());
}

/// A case of a fixture of ICU's dictionaries: its columns before the
/// segments, and the segments.
struct Segmented {
    /// The columns before the segments: its kind and where it is from.
    columns: Vec<String>,
    /// The segments, in order.
    segments: Vec<String>,
}

impl Segmented {
    /// The text.
    fn text(&self) -> String {
        self.segments.concat()
    }

    /// The boundaries between its segments and at its end.
    fn boundaries(&self) -> Vec<usize> {
        let mut at = 0;
        self.segments
            .iter()
            .map(|segment| {
                at += segment.len();
                at
            })
            .collect()
    }
}

/// The cases of a fixture of `tests/fixtures/segmentation/`: tab-separated
/// columns, the last the segments in code points, apart by ` | `.
fn segmented(file: &str) -> Vec<Segmented> {
    let path = format!(
        "{}/tests/fixtures/segmentation/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect(&path);
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut columns: Vec<String> = line.split('\t').map(str::to_owned).collect();
            let last = columns.pop().unwrap_or_default();
            let segments = last
                .split(" | ")
                .map(|segment| segment.split(' ').map(character).collect())
                .collect();
            Segmented { columns, segments }
        })
        .collect()
}

/// The boundaries `kind`'s segmentation finds in `text`: `line` or `word`.
fn segmentation(kind: &str, text: &str) -> Vec<usize> {
    match kind {
        "line" => offsets(&line_breaks(text)),
        "word" => word_ends(&words(text)),
        _ => panic!("a kind of case: {kind}"),
    }
}

/// Verifies: REQ-TEXT-4, REQ-TEXT-5. Technique: scenario (ICU4X's own
/// cases of its dictionaries of Thai, Lao, Khmer and Burmese, the cases
/// of a grapheme cluster ICU4C 79 keeps whole among them). Oracle:
/// reference (`LineBreakDictionary.txt` and `WordBreakDictionary.txt` of
/// `icu_segmenter` 2.4.0, but its words of Chinese and Japanese).
#[test]
fn every_case_of_icu4x_s_dictionaries_is_segmented_as_icu4x_segments_it() {
    let cases = segmented("icu4x.tsv");
    let mut failed = Vec::new();
    for case in &cases {
        let text = case.text();
        let found = segmentation(&case.columns[0], &text);
        if found != case.boundaries() {
            failed.push(format!(
                "{} line {}: expected {:?} found {found:?}",
                case.columns[0],
                case.columns[1],
                case.boundaries()
            ));
        }
    }
    assert_eq!(cases.len(), 165, "73 cases of lines and 92 of words");
    assert_eq!(failed, Vec::<String>::new());
}

/// Verifies: REQ-TEXT-4, REQ-TEXT-5. Technique: scenario (ICU4C's own
/// cases of Thai, Lao, Burmese and Khmer). Oracle: reference (ICU4C's
/// `rbbitst.txt`, which ICU's dictionaries were reviewed by): ICU4X's
/// dictionaries agree with ICU4C's no less than measured when they were
/// taken in (decision 0426) -- 37 of the 51 cases whole, 355 of their 375
/// boundaries found, 32 more found than they mark.
#[test]
fn icu4c_s_cases_of_the_four_languages_are_met_as_measured() {
    let cases = segmented("icu4c.tsv");
    let (mut whole, mut found_marked, mut marked, mut unmarked) = (0, 0, 0, 0);
    for case in &cases {
        let found: BTreeSet<usize> = segmentation(&case.columns[0], &case.text())
            .into_iter()
            .collect();
        let expected: BTreeSet<usize> = case.boundaries().into_iter().collect();
        whole += usize::from(found == expected);
        found_marked += found.intersection(&expected).count();
        marked += expected.len();
        unmarked += found.difference(&expected).count();
    }
    assert_eq!((cases.len(), marked), (51, 375), "the cases of rbbitst.txt");
    assert!(whole >= 37, "{whole} cases whole");
    assert!(found_marked >= 355, "{found_marked} boundaries found");
    assert!(unmarked <= 32, "{unmarked} boundaries more");
}

/// Characters of the classes that meet most in the rules of UAX #14 and
/// #29, whose texts of three characters the tests hold: letters of four
/// scripts and of the four written without spaces, marks, joiners,
/// separators, emoji and their parts, brackets, quotation marks and
/// spaces. [`classes`] holds a character of every class, in texts of two.
const POOL: [char; 39] = [
    'a',
    'Z',
    '1',
    ' ',
    '.',
    ',',
    '!',
    '(',
    ')',
    '"',
    '-',
    '\t',
    '\n',
    '\r',
    '\u{a0}',
    '\u{ad}',
    '\u{300}',
    '\u{5d0}',
    '\u{600}',
    '\u{915}',
    '\u{94d}',
    '\u{e01}',
    '\u{e31}',
    '\u{e40}',
    '\u{e81}',
    '\u{1000}',
    '\u{102c}',
    '\u{1780}',
    '\u{1100}',
    '\u{2028}',
    '\u{2060}',
    '\u{200d}',
    '\u{25cc}',
    '\u{3042}',
    '\u{30a2}',
    '\u{4e00}',
    '\u{ac00}',
    '\u{1f1e6}',
    '\u{1f600}',
];

/// The tree's table of properties: a line for each run of a property's
/// value -- its short name, where the run begins, in hexadecimal, and the
/// value.
const TABLE: &str = include_str!("fixtures/character-database/properties.tsv");

/// The runs of `property` in [`TABLE`], in order: where each begins, and
/// its value.
fn runs(property: &str) -> Vec<(u32, &'static str)> {
    TABLE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
            [name, start, value] if name == property => Some((
                u32::from_str_radix(start, 16).expect("a code point in hexadecimal"),
                value,
            )),
            _ => None,
        })
        .collect()
}

/// The value `runs` give `code`.
fn value_of(runs: &[(u32, &'static str)], code: u32) -> &'static str {
    let at = runs.partition_point(|&(start, _)| start <= code);
    runs[at.checked_sub(1).expect("a run from U+0000")].1
}

/// A character of each value of `Line_Break`, `Grapheme_Cluster_Break`,
/// `Word_Break` and `Sentence_Break` a character has -- the first the table
/// gives it -- and the first character of class `SA` of each of the four
/// scripts the dictionaries read.
fn classes() -> Vec<char> {
    let mut found: Vec<char> = Vec::new();
    for property in ["lb", "GCB", "WB", "SB"] {
        let mut seen = BTreeSet::new();
        for (start, value) in runs(property) {
            if let Some(character) = char::from_u32(start)
                && seen.insert(value)
                && !found.contains(&character)
            {
                found.push(character);
            }
        }
    }
    let (classes, scripts) = (runs("lb"), runs("sc"));
    for script in ["Thai", "Laoo", "Khmr", "Mymr"] {
        let first = (0..=0x10_ffff)
            .filter_map(char::from_u32)
            .find(|&character| {
                value_of(&classes, u32::from(character)) == "SA"
                    && value_of(&scripts, u32::from(character)) == script
            })
            .expect("a character of class SA of the script");
        if !found.contains(&first) {
            found.push(first);
        }
    }
    found
}

/// Every text of up to three characters of [`POOL`], and every text of
/// one and of two characters of [`classes`].
fn texts() -> Vec<String> {
    let mut all = vec![String::new()];
    let mut last = vec![String::new()];
    for _ in 0..3 {
        last = last
            .iter()
            .flat_map(|text| {
                POOL.iter().map(move |&character| {
                    let mut longer = text.clone();
                    longer.push(character);
                    longer
                })
            })
            .collect();
        all.extend(last.iter().cloned());
    }
    let classes = classes();
    for &first in &classes {
        all.push(first.to_string());
        all.extend(
            classes
                .iter()
                .map(|&second| String::from_iter([first, second])),
        );
    }
    all
}

/// Verifies: REQ-TEXT-4, REQ-TEXT-5. Technique: exhaustive (every value
/// of the four properties). Oracle: reference (the tree's table): the
/// texts the properties are held over hold a character of every value of
/// `Line_Break`, `Grapheme_Cluster_Break`, `Word_Break` and
/// `Sentence_Break` a character has, and of each script the dictionaries
/// read.
#[test]
fn the_texts_hold_a_character_of_every_class_the_rules_read() {
    let classes = classes();
    for property in ["lb", "GCB", "WB", "SB"] {
        let runs = runs(property);
        let values: BTreeSet<&str> = runs
            .iter()
            .filter(|&&(start, _)| char::from_u32(start).is_some())
            .map(|&(_, value)| value)
            .collect();
        let held: BTreeSet<&str> = classes
            .iter()
            .map(|&character| value_of(&runs, u32::from(character)))
            .collect();
        assert_eq!(held, values, "{property}");
    }
    let scripts = runs("sc");
    let held: BTreeSet<&str> = classes
        .iter()
        .filter(|&&character| unspaced(character))
        .map(|&character| value_of(&scripts, u32::from(character)))
        .collect();
    for script in ["Thai", "Laoo", "Khmr", "Mymr"] {
        assert!(held.contains(script), "{script}");
    }
}

/// Whether `offsets` begin at 0, end at `text`'s end, ascend strictly and
/// lie on characters' starts.
fn bound(text: &str, offsets: &[usize]) -> bool {
    offsets.first() == Some(&0)
        && offsets.last() == Some(&text.len())
        && offsets.windows(2).all(|pair| pair[0] < pair[1])
        && offsets.iter().all(|&offset| text.is_char_boundary(offset))
}

/// Verifies: REQ-TEXT-5. Technique: combinatorial (every text of
/// [`texts`]). Oracle: property (a segmentation is total: its boundaries
/// begin and end the text, ascend and lie on characters).
#[test]
fn graphemes_and_sentences_cover_every_text_and_part_it_only_between_characters() {
    for text in texts() {
        assert!(bound(&text, graphemes(&text).offsets()), "{text:?}");
        assert!(bound(&text, sentences(&text).offsets()), "{text:?}");
    }
}

/// Verifies: REQ-TEXT-4. Technique: combinatorial (every text of
/// [`texts`]). Oracle: property (no line ends at the text's start, nor
/// inside a grapheme within a run of class `SA` of one script, where the
/// dictionary breaks; the last ends at the text's end, as it must).
#[test]
fn no_dictionary_break_splits_a_grapheme_and_the_last_line_ends_at_the_text_s_end() {
    for text in texts() {
        let graphemes = graphemes(&text);
        let breaks = line_breaks(&text);
        let mut at = vec![0];
        at.extend(breaks.iter().map(|opportunity| opportunity.offset));
        if text.is_empty() {
            assert_eq!(breaks, Vec::new());
            continue;
        }
        assert!(bound(&text, &at), "{text:?}");
        assert!(
            at.iter()
                .filter(|&&offset| inside_run(&text, offset))
                .all(|&offset| graphemes.contains(offset)),
            "{text:?}"
        );
        assert_eq!(
            breaks.last().map(|opportunity| opportunity.kind),
            Some(Break::Mandatory),
            "{text:?}"
        );
    }
}

/// Verifies: REQ-TEXT-5. Technique: combinatorial (every text of
/// [`texts`]). Oracle: property (the words cover the text without a gap;
/// within a run of class `SA` of one script they part where a line may
/// end, a word of letters each).
#[test]
fn the_words_cover_every_text_and_part_runs_without_spaces_where_a_line_may_end() {
    for text in texts() {
        let words = words(&text);
        let mut at = vec![0];
        at.extend(word_ends(&words));
        if text.is_empty() {
            assert_eq!(words, Vec::new());
            continue;
        }
        assert!(bound(&text, &at), "{text:?}");
        assert!(
            words
                .windows(2)
                .all(|pair| pair[0].range.end == pair[1].range.start),
            "{text:?}"
        );
        let inside = |offset: &usize| inside_run(&text, *offset);
        let lines: Vec<usize> = offsets(&line_breaks(&text))
            .into_iter()
            .filter(inside)
            .collect();
        let parts: Vec<usize> = at.iter().copied().filter(inside).collect();
        assert_eq!(parts, lines, "{text:?}");
        for word in &words {
            if text[word.range.clone()]
                .chars()
                .next()
                .is_some_and(unspaced)
            {
                assert_eq!(word.content, Content::Letters, "{text:?}");
            }
        }
    }
}

/// The boundaries of ICU4X's own word segmenter with its dictionaries,
/// those of a grapheme, the text's start left out.
fn icu4x_words(text: &str) -> Vec<usize> {
    use icu_segmenter::WordSegmenter;
    use icu_segmenter::options::WordBreakInvariantOptions;
    let graphemes = graphemes(text);
    let mut segmenter =
        WordSegmenter::new_neo_for_non_complex_scripts(WordBreakInvariantOptions::default());
    segmenter.load_dictionary();
    segmenter
        .segment_str(text)
        .filter(|&offset| offset != 0 && graphemes.contains(offset))
        .collect()
}

/// Verifies: REQ-TEXT-5. Technique: differential (every text of
/// [`texts`], and every case of ICU's dictionaries).
/// Oracle: reference (ICU4X's own word segmenter with the same
/// dictionaries, its boundaries kept to the graphemes'): within a run of
/// class `SA` of one script, the words of `words` part where ICU4X's do.
/// Outside one ICU4X's differ by design, where `words` keeps to UAX #29:
/// ICU4X parts every run for a dictionary from what stands beside it --
/// a format character, a mark of another script -- calls the segment
/// before such a run a word of letters, and gives runs of Han, kana and
/// Hangul to its dictionary of Chinese and Japanese.
#[test]
fn within_a_run_without_spaces_the_words_are_icu4x_s_own() {
    let mut all = texts();
    all.extend(segmented("icu4x.tsv").iter().map(Segmented::text));
    all.extend(segmented("icu4c.tsv").iter().map(Segmented::text));
    let mut failed = Vec::new();
    for text in all {
        let inside = |offset: &usize| inside_run(&text, *offset);
        let ours: Vec<usize> = word_ends(&words(&text))
            .into_iter()
            .filter(inside)
            .collect();
        let theirs: Vec<usize> = icu4x_words(&text).into_iter().filter(inside).collect();
        if ours != theirs {
            failed.push(format!("{text:?}: ours {ours:?} theirs {theirs:?}"));
        }
    }
    assert_eq!(failed, Vec::<String>::new());
}

/// Verifies: REQ-TEXT-5. Technique: boundary (the text's start and end,
/// a boundary and between two). Oracle: specification (a caret moves to
/// the next or the previous boundary, and stays at the ends).
#[test]
fn a_caret_moves_to_the_following_and_the_preceding_boundary() {
    // "e" and COMBINING ACUTE ACCENT, then "x": graphemes at 0, 3 and 4.
    let text = "e\u{301}x";
    let units = graphemes(text);
    assert_eq!(units.offsets(), [0, 3, 4]);
    assert_eq!(units.following(0), Some(3));
    assert_eq!(units.following(1), Some(3));
    assert_eq!(units.following(3), Some(4));
    assert_eq!(units.following(4), None);
    assert_eq!(units.preceding(4), Some(3));
    assert_eq!(units.preceding(2), Some(0));
    assert_eq!(units.preceding(0), None);
    assert!(units.contains(3));
    assert!(!units.contains(1));
    assert_eq!(graphemes("").offsets(), [0]);
    assert_eq!(sentences("").offsets(), [0]);
}

/// Verifies: REQ-TEXT-5. Technique: partition (letters, a number,
/// punctuation and spaces; Thai without spaces). Oracle: specification
/// (UAX #29's word-like segments; ICU's Thai dictionary).
#[test]
fn a_word_says_what_it_holds() {
    let found: Vec<(&str, bool)> = {
        let text = "Pay 42 \u{20ac}!";
        words(text)
            .into_iter()
            .map(|word| (&text[word.range.clone()], word.is_word_like()))
            .collect()
    };
    assert_eq!(
        found,
        [
            ("Pay", true),
            (" ", false),
            ("42", true),
            (" ", false),
            ("\u{20ac}", false),
            ("!", false)
        ]
    );
    let text = "\u{e20}\u{e32}\u{e29}\u{e32}\u{e44}\u{e17}\u{e22}";
    let thai = words(text);
    assert_eq!(
        thai,
        [
            Word {
                range: 0..12,
                content: Content::Letters
            },
            Word {
                range: 12..21,
                content: Content::Letters
            }
        ],
        "THAI's two words, as a line may part them"
    );
    assert_eq!(
        words("12")[0].content,
        Content::Number,
        "a number is no letter"
    );
}

/// Verifies: REQ-TEXT-4. Technique: scenario (a run of Thai at the text's
/// start, after a space, a digit, a bracket, and after a run of Thai and a
/// Thai digit, which ICU4X 2.4's breaker, given the whole text, leaves
/// unbroken). Oracle: reference (the same run alone): the dictionary
/// breaks every run of class `SA` as it breaks the run alone.
#[test]
fn a_run_without_spaces_is_broken_as_alone_wherever_it_stands() {
    let thai = "\u{e20}\u{e32}\u{e29}\u{e32}\u{e44}\u{e17}\u{e22}";
    let alone = offsets(&line_breaks(thai));
    assert_eq!(alone, [12, 21], "THAI's two words");
    for before in ["a ", "1", "(", "\u{e51}", "\u{e01}\u{e32}\u{e51}"] {
        let text = format!("{before}{thai}");
        let shifted: Vec<usize> = alone.iter().map(|offset| offset + before.len()).collect();
        let found: Vec<usize> = offsets(&line_breaks(&text))
            .into_iter()
            .filter(|&offset| offset > before.len())
            .collect();
        assert_eq!(found, shifted, "{text:?}");
    }
}

/// Verifies: REQ-TEXT-4, REQ-TEXT-5. Technique: scenario (a run of Thai
/// and one of Lao that touch, and Thai before a Burmese vowel sign).
/// Oracle: specification (UAX #29's word boundary between the two
/// scripts' runs, WB999, and none before a mark, WB4): a line may end
/// between two scripts' runs where a word ends, and only there.
#[test]
fn a_line_ends_between_two_scripts_without_spaces_where_a_word_does() {
    // THAI LANGUAGE in Thai, then LANGUAGE in Lao.
    let text = "\u{e20}\u{e32}\u{e29}\u{e32}\u{e44}\u{e17}\u{e22}\u{e9e}\u{eb2}\u{eaa}\u{eb2}";
    let lines = offsets(&line_breaks(text));
    assert!(lines.contains(&21), "{lines:?}");
    assert!(word_ends(&words(text)).contains(&21));
    // KO KAI and MYANMAR VOWEL SIGN AA: no word ends before the mark.
    let marked = "\u{e01}\u{102c}";
    assert_eq!(offsets(&line_breaks(marked)), [6]);
    assert_eq!(word_ends(&words(marked)), [6]);
}
