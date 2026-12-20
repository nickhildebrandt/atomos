// SPDX-License-Identifier: GPL-3.0-or-later

//! The open popover's search: GLib's case folding, GtkSourceView's fuzzy
//! match and upstream's scores, row by row as GLib 2.84 and GtkSourceView
//! 5.16 answer them in tests/fixtures/fuzzy/rows.tsv (made by
//! make-fixtures.py beside it), the port's departures each said there; the
//! order the search lists entries in; the bounds; and against those
//! libraries themselves, every character and texts made at random.

mod common;

use atomos_text_editor_model::fuzzy::{
    Keywords, LONGEST_KEYWORD, Search, casefold, fuzzy_match, ranked,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree;

use common::oracle::ask;
use common::table::{rows, text_of};

/// GLib's and GtkSourceView's answers, and the port's where it departs.
const ROWS: &str = include_str!("fixtures/fuzzy/rows.tsv");

/// The program that asks GLib and GtkSourceView.
const ORACLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/fuzzy/oracle.py"
);

/// A score of a row: a number, or `-` for no match.
fn score_of(field: &str, line: usize) -> Option<u32> {
    (field != "-").then(|| {
        field
            .parse()
            .unwrap_or_else(|error| panic!("line {line}: {}", atomos_journal::said(&error)))
    })
}

/// The rows of a kind, each with its line and its fields after the kind.
fn rows_of(kind: &str) -> Vec<(usize, Vec<&'static str>)> {
    rows(ROWS)
        .into_iter()
        .filter(|(_, fields)| fields[0] == kind)
        .map(|(line, fields)| (line, fields[1..].to_vec()))
        .collect()
}

/// The score the port gives an entry for a search as typed: 0 for an
/// empty one, which is no search.
fn score_for(title: &str, subtitle: &str, typed: &str) -> Option<u32> {
    match Search::new(typed) {
        None => Some(0),
        Some(search) => Keywords::new(title, subtitle).score(&search),
    }
}

#[test]
fn texts_are_folded_as_glib_folds_them() {
    let rows = rows_of("casefold");
    assert!(rows.len() >= 10, "the table holds its foldings");
    for (line, fields) in rows {
        assert_eq!(
            casefold(&text_of(fields[0], line)),
            text_of(fields[1], line),
            "line {line}"
        );
    }
}

#[test]
fn fuzzy_matches_score_as_gtksourceview_scores_them() {
    let rows = rows_of("fuzzy");
    assert!(rows.len() >= 15, "the table holds its matches");
    for (line, fields) in rows {
        assert_eq!(
            fuzzy_match(&text_of(fields[0], line), &text_of(fields[1], line)),
            score_of(fields[2], line),
            "line {line}"
        );
    }
}

#[test]
fn entries_score_as_upstream_scores_them() {
    let rows = rows_of("matches");
    assert!(rows.len() >= 12, "the table holds its entries");
    for (line, fields) in rows {
        assert_eq!(
            score_for(
                &text_of(fields[0], line),
                &text_of(fields[1], line),
                &text_of(fields[2], line)
            ),
            score_of(fields[3], line),
            "line {line}"
        );
    }
}

#[test]
fn every_departure_from_upstream_says_upstreams_answer() {
    let departures: Vec<(usize, Vec<&str>)> = rows_of("fuzzy")
        .into_iter()
        .chain(rows_of("matches"))
        .filter(|(_, fields)| fields.last().is_some_and(|why| !why.is_empty()))
        .collect();
    assert_eq!(departures.len(), 4, "the departures are recorded");
    for (line, fields) in departures {
        assert!(
            fields
                .last()
                .is_some_and(|why| why.starts_with("upstream: ")),
            "line {line} says upstream's answer"
        );
    }
}

#[test]
fn a_character_beyond_ascii_is_looked_for_as_itself() {
    assert_eq!(fuzzy_match("\u{65E5}\u{672C}", "\u{672C}"), Some(6));
    assert_eq!(fuzzy_match("a\u{9000}", "\u{E9}"), None);
    assert_eq!(fuzzy_match("\u{C9}x", "\u{E9}"), Some(1));
    assert_eq!(fuzzy_match("x\u{C9}", "\u{E9}"), Some(2));
}

#[test]
fn an_empty_search_is_no_search_and_lists_everything_in_order() {
    assert_eq!(Search::new(""), None);
    let first = Keywords::new("b", "~");
    let second = Keywords::new("a", "~");
    assert_eq!(ranked([(1, &first), (2, &second)], None), vec![1, 2]);
    let search = Search::new("a").unwrap_or_else(|| panic!("a search of one letter"));
    assert_eq!(
        ranked([(1, &first), (2, &second)], Some(&search)),
        vec![2],
        "a search lists only what it matches"
    );
}

#[test]
fn entries_are_listed_best_first_and_ties_in_their_order() {
    let fuzzy = Keywords::new("axb", "~");
    let held = Keywords::new("cab", "~");
    let starts = Keywords::new("abc", "~");
    let also_held = Keywords::new("zab", "~");
    let unmatched = Keywords::new("xyz", "~");
    let search = Search::new("AB").unwrap_or_else(|| panic!("a search of two letters"));
    let listed = ranked(
        [
            ("fuzzy", &fuzzy),
            ("held", &held),
            ("starts", &starts),
            ("unmatched", &unmatched),
            ("also held", &also_held),
        ],
        Some(&search),
    );
    assert_eq!(listed, vec!["starts", "held", "also held", "fuzzy"]);
}

#[test]
fn the_first_keyword_that_holds_the_search_decides() {
    let entry = Keywords::new("xaxbx", "ab-project");
    let fuzzy = Search::new("ab").unwrap_or_else(|| panic!("a search"));
    assert_eq!(entry.score(&fuzzy), Some(0));
    let held = Keywords::new("crab", "about");
    assert_eq!(held.score(&fuzzy), Some(1));
    let fuzzy_both = Keywords::new("a--b", "a-b");
    assert_eq!(fuzzy_both.score(&fuzzy), Some(4), "the better of 6 and 4");
}

#[test]
fn a_keyword_is_kept_to_its_bound_between_characters() {
    let long = format!("{}\u{E9}tail", "a".repeat(LONGEST_KEYWORD - 1));
    let entry = Keywords::new(&long, "");
    let start = Search::new("aaa").unwrap_or_else(|| panic!("a search"));
    assert_eq!(entry.score(&start), Some(0));
    let tail = Search::new("tail").unwrap_or_else(|| panic!("a search"));
    assert_eq!(
        entry.score(&tail),
        None,
        "what lies past the bound is not searched"
    );
}

#[test]
fn a_search_longer_than_any_keyword_matches_nothing() {
    let long = "a".repeat(8 * LONGEST_KEYWORD + 1);
    let search = Search::new(&long).unwrap_or_else(|| panic!("a search"));
    assert_eq!(Keywords::new(&long, &long).score(&search), None);
    let short = Search::new(&long[..8 * LONGEST_KEYWORD]).unwrap_or_else(|| panic!("a search"));
    assert_eq!(
        Keywords::new(&long, "").score(&short),
        None,
        "it is longer than the kept keyword"
    );
    let fits = Search::new(&long[..LONGEST_KEYWORD]).unwrap_or_else(|| panic!("a search"));
    assert_eq!(Keywords::new(&long, "").score(&fits), Some(0));
}

proptest! {
    #[test]
    fn matching_any_texts_ends_in_a_score_or_none(haystack in "\\PC{0,40}", needle in "\\PC{0,8}") {
        let folded = casefold(&needle);
        if let Some(score) = fuzzy_match(&haystack, &folded) {
            prop_assert!(!haystack.is_empty());
            prop_assert!(score as usize <= 3 * haystack.len() + folded.chars().count());
        }
    }

    #[test]
    fn a_text_folded_matches_its_own_start(letters in "[a-z]{1,30}", text in "[a-z0-9 ._-]{1,30}") {
        prop_assert_eq!(fuzzy_match(&letters, &letters), Some(0));
        let entry = Keywords::new(&text.to_uppercase(), "");
        let search = Search::new(&text).unwrap_or_else(|| panic!("a search"));
        prop_assert_eq!(entry.score(&search), Some(0));
    }

    #[test]
    fn ascii_folds_to_its_lower_case(text in "[ -~]{0,40}") {
        prop_assert_eq!(casefold(&text), text.to_ascii_lowercase());
    }

    #[test]
    fn ranking_keeps_only_matches_in_score_order(titles in proptest::collection::vec("[a-c]{1,6}", 0..12), typed in "[a-c]{1,3}") {
        let keywords: Vec<Keywords> = titles.iter().map(|title| Keywords::new(title, "")).collect();
        let search = Search::new(&typed).unwrap_or_else(|| panic!("a search"));
        let listed = ranked(keywords.iter().enumerate(), Some(&search));
        let scores: Vec<u32> = listed.iter().map(|&index| keywords[index].score(&search).unwrap_or(u32::MAX)).collect();
        prop_assert!(scores.windows(2).all(|pair| pair[0] <= pair[1]));
        prop_assert!(scores.iter().all(|&score| score != u32::MAX));
        let matching = keywords.iter().filter(|keywords| keywords.score(&search).is_some()).count();
        prop_assert_eq!(listed.len(), matching);
    }
}

/// GLib's or GtkSourceView's answers to a request of the oracle.
fn ask_glib(operation: &str, items: &serde_json::Value) -> Vec<serde_json::Value> {
    let request = serde_json::json!({ "op": operation, "items": items });
    let answers = ask(ORACLE, &[request]).remove(0);
    serde_json::from_value(answers)
        .unwrap_or_else(|error| panic!("the oracle's answer: {}", atomos_journal::said(&error)))
}

/// A text of the characters a search meets: letters of both cases, digits,
/// punctuation and a few beyond ASCII.
fn a_text(longest: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop::sample::select(vec![
            'a', 'b', 'c', 'A', 'B', '.', '-', ' ', '/', '~', '1', 'x', 'X',
        ]),
        0..longest,
    )
    .prop_map(|characters| characters.into_iter().collect())
}

#[test]
#[ignore = "an oracle: needs python3 with GLib and GtkSourceView 5, and the mechanism stage runs it"]
fn gtksourceview_scores_random_texts_as_the_port() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let mut pairs = Vec::new();
    let mut triples = Vec::new();
    for _ in 0..3000 {
        let mut made = |longest| {
            a_text(longest)
                .new_tree(&mut runner)
                .unwrap_or_else(|why| panic!("a text is made: {why}"))
                .current()
        };
        let (haystack, needle, title, subtitle, typed) =
            (made(16), made(4), made(12), made(12), made(4));
        pairs.push((haystack, casefold(&needle)));
        triples.push((title, subtitle, typed));
    }
    let answers = ask_glib("fuzzy", &serde_json::json!(pairs));
    for ((haystack, needle), answer) in pairs.iter().zip(&answers) {
        let theirs = answer.as_u64().and_then(|score| u32::try_from(score).ok());
        assert_eq!(
            fuzzy_match(haystack, needle),
            theirs,
            "{haystack:?} for {needle:?}"
        );
    }
    let answers = ask_glib("matches", &serde_json::json!(triples));
    for ((title, subtitle, typed), answer) in triples.iter().zip(&answers) {
        let theirs = answer.as_u64().and_then(|score| u32::try_from(score).ok());
        assert_eq!(
            score_for(title, subtitle, typed),
            theirs,
            "{title:?}, {subtitle:?} for {typed:?}"
        );
    }
}

/// Every character GLib's Unicode assigns, but NUL, which a C string cannot
/// hold. A character only a later Unicode assigns is folded and upper-cased
/// by Rust's data, which knows it, where GLib 2.84 leaves it as it is.
fn every_character_glib_knows() -> Vec<char> {
    let characters: Vec<char> = (1..=0x10_FFFF).filter_map(char::from_u32).collect();
    let codes: Vec<u32> = characters.iter().copied().map(u32::from).collect();
    let assigned = ask_glib("assigned", &serde_json::json!(codes));
    assert_eq!(
        assigned.len(),
        characters.len(),
        "every character is answered"
    );
    characters
        .into_iter()
        .zip(assigned)
        .filter(|(_, assigned)| assigned.as_bool() == Some(true))
        .map(|(character, _)| character)
        .collect()
}

#[test]
#[ignore = "an oracle: needs python3 with GLib, and the mechanism stage runs it"]
fn every_character_folds_as_glib_folds_it() {
    let texts: Vec<String> = every_character_glib_knows()
        .iter()
        .map(char::to_string)
        .collect();
    let answers = ask_glib("casefold", &serde_json::json!(texts));
    assert_eq!(answers.len(), texts.len(), "every character is answered");
    let differing: Vec<String> = texts
        .iter()
        .zip(&answers)
        .filter(|(text, answer)| answer.as_str() != Some(casefold(text).as_str()))
        .map(|(text, answer)| format!("{text:?}: GLib {answer}, the port {:?}", casefold(text)))
        .collect();
    assert!(
        differing.is_empty(),
        "{} characters fold otherwise: {:?}",
        differing.len(),
        &differing[..differing.len().min(20)]
    );
}

/// The one character Rust upper-cases a character to, or the character
/// itself where Rust gives more than one.
fn rust_upper(character: char) -> char {
    let mut uppers = character.to_uppercase();
    match (uppers.next(), uppers.next()) {
        (Some(single), None) => single,
        _ => character,
    }
}

/// The match finds a search character as its upper case, so the upper case
/// the port takes shows in what it finds: GLib's upper case of a character
/// is found for it, and Rust's, where that is another, only where it is
/// GLib's. The port's upper case is GLib's where the two differ and Rust's
/// otherwise, so the two candidates decide it. A character whose Rust upper
/// case only a later Unicode assigns (U+0277 to U+A7DD, since Unicode 17)
/// is left out: GLib 2.84 cannot know it.
#[test]
#[ignore = "an oracle: needs python3 with GLib, and the mechanism stage runs it"]
fn every_character_is_found_as_its_glib_upper_case() {
    let characters = every_character_glib_knows();
    let codes: Vec<u32> = characters.iter().copied().map(u32::from).collect();
    let answers = ask_glib("toupper", &serde_json::json!(codes));
    assert_eq!(answers.len(), codes.len(), "every character is answered");
    let candidates: Vec<u32> = characters
        .iter()
        .map(|&character| u32::from(rust_upper(character)))
        .collect();
    let known = ask_glib("assigned", &serde_json::json!(candidates));
    assert_eq!(known.len(), candidates.len(), "every candidate is answered");
    let mut differing = Vec::new();
    for ((&character, answer), known) in characters.iter().zip(&answers).zip(&known) {
        let glib = answer
            .as_u64()
            .and_then(|code| char::from_u32(u32::try_from(code).ok()?))
            .unwrap_or_else(|| panic!("GLib upper-cases {character:?} to a character"));
        let needle = character.to_string();
        if fuzzy_match(&glib.to_string(), &needle).is_none() {
            differing.push(format!("{character:?}: GLib's {glib:?} is not found"));
        }
        let rust = rust_upper(character);
        let found = fuzzy_match(&rust.to_string(), &needle).is_some();
        if known.as_bool() == Some(true) && found != (rust == glib || rust == character) {
            differing.push(format!(
                "{character:?}: Rust's {rust:?} found {found}, GLib's {glib:?}"
            ));
        }
    }
    assert!(
        differing.is_empty(),
        "{} characters upper-case otherwise: {:?}",
        differing.len(),
        &differing[..differing.len().min(20)]
    );
}
