// SPDX-License-Identifier: Apache-2.0

//! The grapheme clusters of a text are those Unicode Standard Annex #29
//! sets: every case of Unicode's own test data, `GraphemeBreakTest.txt`
//! of the version the crate's tables are of, held in
//! `data/character-database/`; and over any text, clusters that put
//! together are the text, found alike by a segmenter that starts anew at a
//! boundary.

use atomos_terminal_text::{Segmenter, clusters};
use proptest::prelude::*;

/// Unicode's test data of grapheme clusters, as published (sources.tsv).
const UNICODE_CASES: &str = include_str!("../data/character-database/GraphemeBreakTest.txt");

/// The mark of a boundary in the test data: DIVISION SIGN.
const BOUNDARY: &str = "\u{f7}";

/// The mark of a place that is no boundary: MULTIPLICATION SIGN.
const JOINED: &str = "\u{d7}";

/// Each case of the test data: its line's number, its text, and for each
/// character whether a cluster begins at it. A line that does not read is
/// a case of no character, which no text agrees with.
fn unicode_cases() -> Vec<(usize, String, Vec<bool>)> {
    let mut cases = Vec::new();
    for (index, line) in UNICODE_CASES.lines().enumerate() {
        let data = line.split_once('#').map_or(line, |(data, _)| data).trim();
        if data.is_empty() {
            continue;
        }
        let mut text = String::new();
        let mut begins = Vec::new();
        let mut marked = None;
        for token in data.split_whitespace() {
            match token {
                BOUNDARY => marked = Some(true),
                JOINED => marked = Some(false),
                code => {
                    let character = u32::from_str_radix(code, 16).ok().and_then(char::from_u32);
                    let (Some(character), Some(boundary)) = (character, marked.take()) else {
                        begins.clear();
                        break;
                    };
                    text.push(character);
                    begins.push(boundary);
                }
            }
        }
        cases.push((index + 1, text, begins));
    }
    cases
}

/// Verifies: REQ-OUT-6. Technique: specification-based (every case of
/// Unicode's test data, the count of them the file states). Oracle:
/// reference (Unicode's GraphemeBreakTest.txt of Unicode 18.0.0, each
/// boundary as the annex's rules set it).
#[test]
fn every_case_of_unicode_s_test_data_is_split_as_unicode_splits_it() {
    let cases = unicode_cases();
    let stated: usize = UNICODE_CASES
        .lines()
        .find_map(|line| line.strip_prefix("# Lines: "))
        .and_then(|count| count.trim().parse().ok())
        .expect("the file states how many cases it holds");
    assert_eq!(cases.len(), stated, "every case read");
    let mut wrong = Vec::new();
    for (line, text, begins) in &cases {
        let mut segmenter = Segmenter::new();
        let said: Vec<bool> = text
            .chars()
            .map(|character| segmenter.boundary_before(character))
            .collect();
        let mut expected: Vec<String> = Vec::new();
        for (character, &first) in text.chars().zip(begins) {
            match expected.last_mut() {
                Some(cluster) if !first => cluster.push(character),
                _ => expected.push(character.to_string()),
            }
        }
        let split: Vec<&str> = clusters(text).collect();
        if begins.is_empty() || &said != begins || split != expected {
            wrong.push(format!("line {line}: {text:?} split as {split:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} cases differ, first {:?}",
        wrong.len(),
        cases.len(),
        wrong.iter().take(8).collect::<Vec<_>>()
    );
}

/// Texts of the characters each rule names, and any others.
fn grapheme_texts() -> impl Strategy<Value = String> {
    let character = prop_oneof![
        3 => proptest::sample::select(vec![
            'a', '\r', '\n', '\u{7}', '\u{308}', '\u{300}', '\u{200d}', '\u{1f1e6}', '\u{1f1e7}',
            '\u{600}', '\u{903}', '\u{1100}', '\u{1161}', '\u{11a8}', '\u{ac00}', '\u{ac01}',
            '\u{915}', '\u{924}', '\u{94d}', '\u{11a3a}', '\u{1f476}', '\u{1f3ff}', '\u{a9}',
        ]),
        1 => any::<char>(),
    ];
    proptest::collection::vec(character, 0..32)
        .prop_map(|characters| characters.into_iter().collect())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-OUT-6. Technique: property. Oracle: invariant (the
    /// clusters put together are the text, none empty, one for each
    /// character the segmenter says begins one).
    #[test]
    fn the_clusters_of_a_text_put_together_are_the_text(text in grapheme_texts()) {
        let split: Vec<&str> = clusters(&text).collect();
        prop_assert_eq!(split.concat(), text.clone());
        prop_assert!(split.iter().all(|cluster| !cluster.is_empty()));
        let mut segmenter = Segmenter::new();
        let begun = text.chars().filter(|&character| segmenter.boundary_before(character)).count();
        prop_assert_eq!(split.len(), begun);
    }

    /// Verifies: REQ-OUT-6. Technique: property. Oracle: relation (the
    /// clusters after any boundary are those of the text from there on: a
    /// new segmenter at a boundary goes on as the one before it would).
    #[test]
    fn a_text_from_a_boundary_on_is_split_as_it_was(text in grapheme_texts()) {
        let split: Vec<&str> = clusters(&text).collect();
        let mut at = 0;
        for (index, cluster) in split.iter().enumerate() {
            let rest: Vec<&str> = clusters(&text[at..]).collect();
            prop_assert_eq!(&rest[..], &split[index..]);
            at += cluster.len();
        }
    }
}
