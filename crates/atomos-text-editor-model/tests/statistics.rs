// SPDX-License-Identifier: GPL-3.0-or-later

//! What the properties panel counts of a document: row by row as Pango 1.56
//! says when its attributes are read one for each character, in
//! tests/fixtures/statistics/rows.tsv (made by make-fixtures.py beside it),
//! with what upstream's worker counted instead where it erred; a text counted
//! in parts as whole; and against Pango itself, every character and texts
//! made at random.

mod common;

use atomos_text_editor_model::statistics::{Counter, Statistics, count};
use proptest::prelude::*;
use proptest::strategy::ValueTree;

use common::oracle::ask;
use common::table::{rows, text_of};

/// Pango's answers, and upstream's where it erred.
const ROWS: &str = include_str!("fixtures/statistics/rows.tsv");

/// The program that asks Pango.
const ORACLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/statistics/oracle.py"
);

/// A text of the table, and what is counted of it.
struct Sample {
    /// The sample's line in the file, from one.
    line: usize,
    /// The text counted.
    text: String,
    /// What the port counts.
    counted: Statistics,
    /// What upstream counted, `-` where the same.
    upstream: String,
    /// Why upstream counted otherwise.
    why: String,
}

/// A count of a row.
fn number(field: &str, line: usize) -> u64 {
    field
        .parse()
        .unwrap_or_else(|error| panic!("line {line}: {}", atomos_error::said(&error)))
}

/// The samples of the table.
fn samples() -> Vec<Sample> {
    rows(ROWS)
        .into_iter()
        .map(|(line, fields)| {
            let [text, characters, lines, spaces, words, upstream, why] = fields[..] else {
                panic!("line {line} has seven fields");
            };
            Sample {
                line,
                text: text_of(text, line),
                counted: Statistics {
                    characters: number(characters, line),
                    lines: number(lines, line),
                    spaces: number(spaces, line),
                    words: number(words, line),
                },
                upstream: upstream.to_owned(),
                why: why.to_owned(),
            }
        })
        .collect()
}

#[test]
fn every_row_counts_as_pango_says() {
    let rows = samples();
    assert!(rows.len() >= 30, "the table holds its rows");
    for row in rows {
        assert_eq!(
            count(&row.text),
            row.counted,
            "line {}: {:?}",
            row.line,
            row.text
        );
    }
}

#[test]
fn every_row_upstream_counted_otherwise_says_why() {
    let rows = samples();
    let departing: Vec<&Sample> = rows.iter().filter(|row| row.upstream != "-").collect();
    assert!(departing.len() >= 10, "upstream's errors are recorded");
    for row in departing {
        assert!(!row.why.is_empty(), "line {} says why", row.line);
        assert_ne!(
            row.upstream,
            format!(
                "{}/{}/{}/{}",
                row.counted.characters, row.counted.lines, row.counted.spaces, row.counted.words
            ),
            "line {} differs",
            row.line
        );
    }
}

#[test]
fn a_windows_line_end_counts_two_spaces() {
    let counted = count("a\r\nb\r\n");
    assert_eq!(counted.spaces, 4);
    assert_eq!(counted.printable(), 2, "a and b alone are printable");
}

#[test]
fn printable_characters_are_those_not_white() {
    let counted = count("one two\tthree\u{3000}four\n");
    assert_eq!(counted.characters, 19);
    assert_eq!(counted.spaces, 4);
    assert_eq!(counted.printable(), 15);
}

#[test]
fn a_run_of_thai_letters_is_one_word() {
    // Pango finds two words here with libthai's dictionary (sawasdee and
    // khrap); the port, without a dictionary, finds the one run.
    let counted =
        count("\u{0E2A}\u{0E27}\u{0E31}\u{0E2A}\u{0E14}\u{0E35}\u{0E04}\u{0E23}\u{0E31}\u{0E1A}");
    assert_eq!(counted.words, 1);
}

#[test]
fn japanese_words_split_where_pango_splits_them() {
    assert_eq!(
        count("\u{3072}\u{3089}\u{30AB}\u{30BF}").words,
        2,
        "hiragana, then katakana"
    );
    assert_eq!(
        count("\u{30AB}\u{30BF}\u{3072}\u{3089}").words,
        1,
        "katakana takes hiragana in"
    );
    assert_eq!(
        count("\u{2F00}\u{3072}\u{2F01}x").words,
        2,
        "a Kangxi radical is a symbol, and ends a word"
    );
    assert_eq!(
        count("1\u{3072}").words,
        1,
        "a word of numbers takes any letter in"
    );
    assert_eq!(
        count("a1\u{3072}").words,
        2,
        "a word of letters does not take hiragana after a number"
    );
    assert_eq!(
        count("\u{3072}\u{0301}\u{3089}").words,
        1,
        "a mark between keeps the word"
    );
    assert_eq!(
        count("\u{3072}\u{4E2D}").words,
        2,
        "hiragana followed by an ideograph"
    );
}

#[test]
fn a_counter_starts_empty() {
    assert_eq!(Counter::new().finish(), Statistics::default());
    assert_eq!(Counter::default().finish(), count(""));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_text_counted_in_parts_counts_as_whole(text in "\\PC{0,60}|[a \\r\\n\u{3072}\u{30AB}1.]{0,60}", cuts in proptest::collection::vec(0usize..64, 0..6)) {
        let mut counter = Counter::new();
        let mut start = 0;
        let mut boundaries: Vec<usize> = cuts.into_iter().map(|cut| cut.min(text.len())).filter(|&cut| text.is_char_boundary(cut)).collect();
        boundaries.sort_unstable();
        for cut in boundaries {
            counter.feed(&text[start..cut]);
            start = cut;
        }
        counter.feed(&text[start..]);
        prop_assert_eq!(counter.finish(), count(&text));
    }

    #[test]
    fn counts_stay_within_the_characters(text in "\\PC{0,80}") {
        let counted = count(&text);
        prop_assert_eq!(counted.characters, text.chars().count() as u64);
        prop_assert!(counted.spaces <= counted.characters);
        prop_assert!(counted.words <= counted.characters);
        prop_assert!(counted.lines <= counted.characters);
        prop_assert_eq!(counted.lines, text.matches('\n').count() as u64 + u64::from(!text.is_empty() && !text.ends_with('\n')));
    }
}

/// What Pango counts of texts, read one attribute for each character.
fn ask_pango(texts: &[String]) -> Vec<Statistics> {
    let requests: Vec<atomos_json::Value> =
        texts.iter().map(|text| atomos_json::json!(text)).collect();
    ask(ORACLE, &requests)
        .into_iter()
        .map(|answer| {
            let field = |name: &str| {
                answer["port"][name]
                    .as_u64()
                    .unwrap_or_else(|| panic!("{name} is counted"))
            };
            Statistics {
                characters: field("characters"),
                lines: field("lines"),
                spaces: field("spaces"),
                words: field("words"),
            }
        })
        .collect()
}

/// How many texts of the sweep over every character one run of the oracle
/// is asked: 2^17, of about 2.2 million.
const SWEPT: usize = 1 << 17;

/// Whether Pango tailors a character's words with a dictionary: Thai.
fn tailored(character: char) -> bool {
    ('\u{0E00}'..='\u{0E7F}').contains(&character)
}

#[test]
#[ignore = "an oracle: needs the pinned python3 and Pango, and the mechanism stage runs it"]
fn every_character_starts_continues_or_ends_a_word_as_pango_says() {
    let characters: Vec<char> = (1..=0x10_FFFF)
        .filter_map(char::from_u32)
        .filter(|&character| !tailored(character) && character != '\n')
        .collect();
    let texts: Vec<String> = characters
        .iter()
        .flat_map(|character| [format!(" {character}"), format!("a{character}b")])
        .collect();
    // Asked in parts, each part a run of the oracle within Timeout::Answer:
    // the whole sweep took 40 s alone (atomos-build10, 2026-12-25), past the
    // half minute a loaded gate left it; a part is a sixteenth of that.
    let mut answers: Vec<Statistics> = Vec::with_capacity(texts.len());
    for part in texts.chunks(SWEPT) {
        answers.extend(ask_pango(part));
    }
    assert_eq!(answers.len(), texts.len(), "every text is answered");
    let differing: Vec<String> = texts
        .iter()
        .zip(&answers)
        .filter(|(text, answer)| count(text) != **answer)
        .map(|(text, answer)| format!("{text:?}: Pango {answer:?}, the port {:?}", count(text)))
        .collect();
    assert!(
        differing.is_empty(),
        "{} count otherwise: {:?}",
        differing.len(),
        &differing[..differing.len().min(20)]
    );
}

#[test]
#[ignore = "an oracle: needs the pinned python3 and Pango, and the mechanism stage runs it"]
fn pango_counts_random_texts_as_the_port() {
    let alphabet = prop::sample::select(vec![
        'a',
        'Z',
        '1',
        ' ',
        '\t',
        '\n',
        '\r',
        '.',
        '\'',
        '-',
        '_',
        '\u{A0}',
        '\u{AD}',
        '\u{200C}',
        '\u{301}',
        '\u{3072}',
        '\u{30AB}',
        '\u{2F00}',
        '\u{4E2D}',
        '\u{3B1}',
        '\u{5D0}',
        '\u{627}',
        '\u{2160}',
        '\u{24B6}',
        '\u{1F600}',
        '\u{2028}',
        '\u{3000}',
        '\u{E9}',
    ]);
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let texts: Vec<String> = (0..5000)
        .map(|_| {
            proptest::collection::vec(alphabet.clone(), 0..24)
                .new_tree(&mut runner)
                .unwrap_or_else(|why| panic!("a text is made: {why}"))
                .current()
                .into_iter()
                .collect()
        })
        .collect();
    let answers = ask_pango(&texts);
    assert_eq!(answers.len(), texts.len(), "every text is answered");
    for (text, answer) in texts.iter().zip(answers) {
        assert_eq!(count(text), answer, "{text:?}");
    }
}
