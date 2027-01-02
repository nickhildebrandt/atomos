// SPDX-License-Identifier: Apache-2.0

//! `atomos_text::bidirectional::Paragraphs` and `SingleParagraph` held to
//! Unicode's own conformance files of the tree's version,
//! `BidiCharacterTest.txt` and `BidiTest.txt` of 18.0.0, which the
//! database `atomos-terminal-text` carries holds to their SHA-256: every
//! case's paragraph level, the level of each character and the order a line
//! shows them in, read from the runs of a line that is the whole paragraph,
//! every failure said together; and the direction of strong characters and
//! the mirrors of characters held to the database.

mod common;

use std::ops::Range;

use atomos_text::bidirectional::{
    Direction, Paragraphs, Properties, Run, SingleParagraph, first_strong, mirror, strong,
};
use unicode_bidi::BidiClass;
use unicode_bidi::data_source::BidiDataSource;

use common::database;

/// What a line of a text resolves to: the paragraph's level, each
/// character's level, and the characters in the order the line shows
/// them, by their indices -- the characters rule X9 removes (BN and the
/// explicit formatting characters) without a level and left out of the
/// order, as the files write them.
#[derive(Debug, PartialEq, Eq)]
struct Resolved {
    /// The paragraph's embedding level.
    paragraph: u8,
    /// Each character's level, none for one X9 removes.
    levels: Vec<Option<u8>>,
    /// The characters' indices left to right.
    order: Vec<usize>,
}

/// Whether rule X9 removes `character`: an embedding, an override, their
/// end, or a boundary neutral.
fn removed(character: char) -> bool {
    matches!(
        Properties.bidi_class(character),
        BidiClass::RLE
            | BidiClass::LRE
            | BidiClass::RLO
            | BidiClass::LRO
            | BidiClass::PDF
            | BidiClass::BN
    )
}

/// `text`, one paragraph, resolved in `direction` and laid out as one line.
fn resolve(text: &str, direction: Option<Direction>) -> Resolved {
    let paragraphs = Paragraphs::new(text, direction);
    let all = paragraphs.paragraphs();
    assert_eq!(all.len(), 1, "one paragraph: {text:?}");
    resolved(text, all[0].level, &paragraphs.line(0..text.len()))
}

/// `text` resolved as a single paragraph in `direction` and laid out as
/// one line.
fn resolve_single(text: &str, direction: Option<Direction>) -> Resolved {
    let paragraph = SingleParagraph::new(text, direction);
    let level = u8::from(paragraph.is_right_to_left());
    resolved(text, level, &paragraph.line(0..text.len()))
}

/// What the runs `runs` of the line that is the whole of `text`, a
/// paragraph of the level `paragraph`, resolve it to.
fn resolved(text: &str, paragraph: u8, runs: &[Run]) -> Resolved {
    let starts: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
    let index = |at: usize| starts.partition_point(|&start| start < at);
    let mut levels = vec![None; starts.len()];
    let mut order = Vec::new();
    for Run { range, level } in runs {
        let characters: Range<usize> = index(range.start)..index(range.end);
        let mut shown: Vec<usize> = characters.clone().collect();
        if level % 2 == 1 {
            shown.reverse();
        }
        for at in characters {
            levels[at] = Some(*level);
        }
        order.extend(shown);
    }
    let characters: Vec<char> = text.chars().collect();
    for (at, character) in characters.iter().enumerate() {
        if removed(*character) {
            levels[at] = None;
        }
    }
    order.retain(|&at| !removed(characters[at]));
    Resolved {
        paragraph,
        levels,
        order,
    }
}

/// A list of levels as the files write it: numbers, and `x` for none.
fn levels(written: &str) -> Vec<Option<u8>> {
    written
        .split_whitespace()
        .map(|level| level.parse().ok())
        .collect()
}

/// A list of indices as the files write it.
fn order(written: &str) -> Vec<usize> {
    written
        .split_whitespace()
        .map(|at| at.parse().unwrap_or_else(|_| panic!("an index: {at}")))
        .collect()
}

/// Verifies: REQ-TEXT-6. Technique: exhaustive (every case of Unicode's
/// file of the tree's version, resolved by `Paragraphs` and by
/// `SingleParagraph`). Oracle: specification (UAX #9 18.0.0,
/// `BidiCharacterTest.txt`: brackets, numbers and isolates by their
/// characters).
#[test]
fn every_case_of_unicode_s_bidi_character_test_holds() {
    let mut count = 0;
    let mut failed = Vec::new();
    for (index, line) in database("BidiCharacterTest.txt").lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(';').collect();
        let [codes, direction, paragraph, written_levels, written_order] = fields[..] else {
            panic!("a case of five fields, line {}", index + 1);
        };
        let text: String = codes
            .split_whitespace()
            .map(|code| {
                u32::from_str_radix(code, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or_else(|| panic!("a character: {code}"))
            })
            .collect();
        let direction = match direction {
            "0" => Some(Direction::LeftToRight),
            "1" => Some(Direction::RightToLeft),
            _ => None,
        };
        let expected = Resolved {
            paragraph: paragraph.parse().unwrap_or(u8::MAX),
            levels: levels(written_levels),
            order: order(written_order),
        };
        count += 1;
        for (how, found) in [
            ("paragraphs", resolve(&text, direction)),
            ("single", resolve_single(&text, direction)),
        ] {
            if found != expected {
                failed.push(format!(
                    "line {} ({how}): expected {expected:?} found {found:?}",
                    index + 1
                ));
            }
        }
    }
    assert_eq!(count, 91_707, "the cases of BidiCharacterTest 18.0.0");
    assert_eq!(failed, Vec::<String>::new());
}

/// A character of each class, as `BidiTest.txt` names them: none a
/// bracket, which the file's cases leave out, and the paragraph separator
/// only ever the last.
fn of_class(class: &str) -> char {
    match class {
        "L" => 'a',
        "R" => '\u{5d0}',
        "AL" => '\u{627}',
        "EN" => '1',
        "ES" => '+',
        "ET" => '#',
        "AN" => '\u{660}',
        "CS" => ',',
        "NSM" => '\u{300}',
        "BN" => '\u{ad}',
        "B" => '\u{2029}',
        "S" => '\t',
        "WS" => ' ',
        "ON" => '!',
        "LRE" => '\u{202a}',
        "RLE" => '\u{202b}',
        "PDF" => '\u{202c}',
        "LRO" => '\u{202d}',
        "RLO" => '\u{202e}',
        "LRI" => '\u{2066}',
        "RLI" => '\u{2067}',
        "FSI" => '\u{2068}',
        "PDI" => '\u{2069}',
        _ => panic!("a class of UAX #9: {class}"),
    }
}

/// Verifies: REQ-TEXT-6. Technique: exhaustive (every case of Unicode's
/// file, in each paragraph direction it names). Oracle: specification
/// (UAX #9 18.0.0, `BidiTest.txt`: every sequence of classes up to four
/// long, and longer ones), each class by a character of it, whose class
/// the source gives.
#[test]
fn every_case_of_unicode_s_bidi_test_holds() {
    let mut expected_levels = Vec::new();
    let mut expected_order = Vec::new();
    let mut count = 0;
    let mut failed = Vec::new();
    for (index, line) in database("BidiTest.txt").lines().enumerate() {
        if let Some(written) = line.strip_prefix("@Levels:") {
            expected_levels = levels(written);
            continue;
        }
        if let Some(written) = line.strip_prefix("@Reorder:") {
            expected_order = order(written);
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let Some((classes, set)) = line.split_once(';') else {
            panic!("a case of two fields, line {}", index + 1);
        };
        let text: String = classes.split_whitespace().map(of_class).collect();
        let set = u8::from_str_radix(set.trim(), 16).expect("a set of directions in hexadecimal");
        for (bit, direction) in [
            (1, None),
            (2, Some(Direction::LeftToRight)),
            (4, Some(Direction::RightToLeft)),
        ] {
            if set & bit == 0 {
                continue;
            }
            count += 1;
            let found = resolve(&text, direction);
            if (&found.levels, &found.order) != (&expected_levels, &expected_order) {
                failed.push(format!(
                    "line {} ({direction:?}): expected {expected_levels:?} {expected_order:?} found {:?} {:?}",
                    index + 1,
                    found.levels,
                    found.order
                ));
            }
        }
    }
    assert_eq!(
        count, 770_241,
        "the cases of BidiTest 18.0.0, a direction each"
    );
    assert_eq!(failed, Vec::<String>::new());
}

/// Verifies: REQ-TEXT-6. Technique: property (each class's character, as
/// the source gives its class). Oracle: specification (UAX #44's
/// `Bidi_Class` of each character the file's cases are written with).
#[test]
fn each_class_of_bidi_test_is_written_with_a_character_of_it() {
    for class in [
        "L", "R", "AL", "EN", "ES", "ET", "AN", "CS", "NSM", "BN", "B", "S", "WS", "ON", "LRE",
        "RLE", "PDF", "LRO", "RLO", "LRI", "RLI", "FSI", "PDI",
    ] {
        let character = of_class(class);
        assert_eq!(
            format!("{:?}", Properties.bidi_class(character)),
            class,
            "U+{:04X}",
            u32::from(character)
        );
        assert!(
            Properties.bidi_matched_opening_bracket(character).is_none(),
            "{class} is written with no bracket"
        );
    }
}

/// Verifies: REQ-TEXT-6. Technique: boundary (an empty text, a line past
/// its paragraph's end, inside a character, and empty; a second
/// paragraph). Oracle: specification (UAX #9, P1: a paragraph ends after
/// its separator; a line lies within one paragraph).
#[test]
fn a_line_is_taken_within_its_paragraph_and_on_characters() {
    assert_eq!(Paragraphs::new("", None).paragraphs(), Vec::new());
    assert_eq!(Paragraphs::new("", None).line(0..0), Vec::new());
    // ALEF BET, a paragraph separator, then "ab".
    let text = "\u{5d0}\u{5d1}\u{2029}ab";
    let paragraphs = Paragraphs::new(text, None);
    let all = paragraphs.paragraphs();
    assert_eq!(
        all.iter()
            .map(|paragraph| (paragraph.range.clone(), paragraph.is_right_to_left()))
            .collect::<Vec<_>>(),
        [(0..7, true), (7..9, false)]
    );
    let runs = |line: Range<usize>| {
        paragraphs
            .line(line)
            .into_iter()
            .map(|run| (run.range, run.level))
            .collect::<Vec<_>>()
    };
    // The first paragraph's line, asked past its end: its letters right
    // to left, the separator at the paragraph's level (L1).
    assert_eq!(runs(0..9), [(0..7, 1)]);
    // Begun inside ALEF: from its start.
    assert_eq!(runs(1..4), [(0..4, 1)]);
    assert_eq!(runs(7..9), [(7..9, 0)]);
    assert_eq!(runs(3..3), []);
    assert_eq!(runs(9..12), []);
    assert!(paragraphs.line(0..4)[0].is_right_to_left());
    let forced = Paragraphs::new("ab", Some(Direction::RightToLeft));
    assert_eq!(forced.paragraphs()[0].level, 1);
    assert_eq!(
        forced
            .line(0..2)
            .into_iter()
            .map(|run| (run.range, run.level))
            .collect::<Vec<_>>(),
        [(0..2, 2)]
    );
}

/// Verifies: REQ-TEXT-3. Technique: boundary (a separator inside the
/// text, a line past its end, inside a character and empty, an empty
/// text). Oracle: specification (UAX #9: X8 and L1 resolve a separator;
/// P2 and P3 find the direction; a line lies within its paragraph).
#[test]
fn a_single_paragraph_holds_its_separators_and_its_lines() {
    // ALEF BET, a paragraph separator, then "ab": one paragraph, right to
    // left by its first strong character, "ab" a run of level 2.
    let text = "\u{5d0}\u{5d1}\u{2029}ab";
    let paragraph = SingleParagraph::new(text, None);
    assert!(paragraph.is_right_to_left());
    assert!(!paragraph.is_uniform());
    assert_eq!(paragraph.level_at(7), Some(2));
    assert_eq!(paragraph.level_at(9), None);
    let runs = |line: std::ops::Range<usize>| {
        paragraph
            .line(line)
            .into_iter()
            .map(|run| (run.range, run.level))
            .collect::<Vec<_>>()
    };
    assert_eq!(runs(0..12), [(7..9, 2), (0..7, 1)]);
    assert_eq!(runs(1..4), [(0..4, 1)]);
    assert_eq!(runs(3..3), []);
    assert_eq!(runs(9..12), []);
    let uniform = SingleParagraph::new("\u{5d0} \u{5d1}", None);
    assert!(uniform.is_uniform());
    let forced = SingleParagraph::new("ab", Some(Direction::RightToLeft));
    assert_eq!(
        (forced.is_right_to_left(), forced.is_uniform()),
        (true, false)
    );
    let left = SingleParagraph::new("ab", Some(Direction::LeftToRight));
    assert_eq!((left.is_right_to_left(), left.is_uniform()), (false, true));
    assert_eq!(SingleParagraph::new("", None).line(0..0), []);
}

/// Verifies: REQ-TEXT-3. Technique: partition (Latin first, Hebrew first,
/// a strong character inside an isolate only, none, one after a paragraph
/// separator, which ends an open isolate). Oracle: specification (UAX #9,
/// P2 and P3; X8 ends every isolate at a paragraph separator).
#[test]
fn the_first_strong_character_outside_an_isolate_sets_the_direction() {
    assert_eq!(first_strong("1 a \u{5d0}"), Some(Direction::LeftToRight));
    assert_eq!(first_strong("! \u{627} a"), Some(Direction::RightToLeft));
    assert_eq!(
        first_strong("\u{2067}a\u{2069}\u{5d0}"),
        Some(Direction::RightToLeft)
    );
    assert_eq!(first_strong("\u{2068}a"), None);
    assert_eq!(first_strong("12 !"), None);
    assert_eq!(
        first_strong("1\u{2029}\u{5d0}"),
        Some(Direction::RightToLeft)
    );
    assert_eq!(
        first_strong("\u{2066}\u{5d0}\u{2029}a"),
        Some(Direction::LeftToRight)
    );
}

/// Verifies: REQ-TEXT-3. Technique: exhaustive (every code point).
/// Oracle: differential (the class the source gives each character, held
/// to the tree's database by `character_database.rs`: L left to right, R
/// and AL right to left, every other class none).
#[test]
fn every_character_is_strong_as_its_class_says() {
    let mut failed = Vec::new();
    for character in (0..=0x10_ffff).filter_map(char::from_u32) {
        let expected = match Properties.bidi_class(character) {
            BidiClass::L => Some(Direction::LeftToRight),
            BidiClass::R | BidiClass::AL => Some(Direction::RightToLeft),
            _ => None,
        };
        if strong(character) != expected {
            failed.push(u32::from(character));
        }
    }
    assert_eq!(failed, Vec::<u32>::new());
}

/// Verifies: REQ-TEXT-3. Technique: exhaustive (every code point).
/// Oracle: specification (the tree's `BidiMirroring.txt`: each
/// character's `Bidi_Mirroring_Glyph`, none for every other).
#[test]
fn every_character_is_mirrored_as_the_database_says() {
    let mut expected = std::collections::BTreeMap::new();
    for line in database("BidiMirroring.txt").lines() {
        let data = line.split('#').next().unwrap_or_default();
        let Some((from, to)) = data.split_once(';') else {
            continue;
        };
        let code = |field: &str| {
            u32::from_str_radix(field.trim(), 16)
                .ok()
                .and_then(char::from_u32)
                .unwrap_or_else(|| panic!("a character: {field}"))
        };
        expected.insert(code(from), code(to));
    }
    assert!(expected.len() > 400, "the file's pairs: {}", expected.len());
    let mut failed = Vec::new();
    for character in (0..=0x10_ffff).filter_map(char::from_u32) {
        if mirror(character) != expected.get(&character).copied() {
            failed.push(u32::from(character));
        }
    }
    assert_eq!(failed, Vec::<u32>::new());
}
