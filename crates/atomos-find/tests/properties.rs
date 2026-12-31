// SPDX-License-Identifier: Apache-2.0

//! The search over chunks held to a search of the flattened text: for any
//! text cut into any chunks -- a character's bytes split among them, empty
//! chunks between -- and any query, its matches, the next from any offset,
//! the one before any offset and the count are what regex-automata's meta
//! engine, which never walks chunks and chooses its own engines, gives over
//! the text whole; and a literal's matches what a search written plainly
//! here gives.

use std::ops::{ControlFlow, Range};

use atomos_find::{Count, Finder, Pieces, Queries, Tally, Wrap};
use atomos_patterns::query::{Case, Syntax};
use proptest::prelude::*;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input, meta};

/// The pieces texts are made of: letters both cases, lines of both ends,
/// characters of two, three and four bytes, and letters whose case folds
/// to a character of another length (KELVIN SIGN, LATIN SMALL LETTER LONG
/// S).
const PIECES: &[&str] = &[
    "a",
    "b",
    "A",
    "B",
    "x",
    " ",
    "\n",
    "\r\n",
    "\u{E4}",
    "\u{C4}",
    "\u{20AC}",
    "\u{1F600}",
    "k",
    "\u{212A}",
    "s",
    "\u{17F}",
];

/// The parts expressions are made of: repetitions, alternatives, classes,
/// a line's start and end, ASCII's word boundary, the empty match.
const PARTS: &[&str] = &[
    "a",
    "b",
    "x",
    "a+",
    "b*",
    "a|b",
    "(?:ab|a)",
    "[a\u{E4}]+",
    "^",
    "$",
    "^a",
    "b$",
    r"(?-u:\b)",
    ".",
    r"\s+",
    r"\w",
    "(?i)a",
    "\u{E4}",
    "\u{20AC}",
    "a??",
    "x{2}",
    r"[^a\n]",
];

/// A text of up to 40 pieces.
fn text() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(PIECES), 0..40).prop_map(|pieces| pieces.concat())
}

/// A literal of one to four pieces.
fn literal() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(PIECES), 1..5).prop_map(|pieces| pieces.concat())
}

/// An expression of one to four parts.
fn expression() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(PARTS), 1..5).prop_map(|parts| parts.concat())
}

/// `text` cut at `cuts`, each taken modulo its length and one more.
fn cut<'t>(text: &'t [u8], cuts: &[usize]) -> Vec<&'t [u8]> {
    let mut places: Vec<usize> = cuts.iter().map(|cut| cut % (text.len() + 1)).collect();
    places.sort_unstable();
    let mut pieces = Vec::new();
    let mut start = 0;
    for place in places {
        pieces.push(&text[start..place]);
        start = place;
    }
    pieces.push(&text[start..]);
    pieces
}

/// The reference for `pattern` with case insensitive or not, configured
/// as the search reads an expression.
fn reference(pattern: &str, insensitive: bool) -> meta::Regex {
    meta::Regex::builder()
        .syntax(
            syntax::Config::new()
                .case_insensitive(insensitive)
                .multi_line(true)
                .crlf(true),
        )
        .build(pattern)
        .expect("the reference's expression")
}

/// The reference's matches of `text` from `from`, the empty passed over.
fn referred(regex: &meta::Regex, text: &[u8], from: usize) -> Vec<Range<u64>> {
    regex
        .find_iter(Input::new(text).range(from..))
        .filter(|found| !found.is_empty())
        .map(|found| offsets(found.range()))
        .collect()
}

/// The match that begins nearest before `before` and ends by it, by the
/// reference anchored at each place back from it.
fn referred_before(regex: &meta::Regex, text: &[u8], before: usize) -> Option<Range<u64>> {
    (0..before).rev().find_map(|start| {
        regex
            .search(
                &Input::new(text)
                    .range(start..before)
                    .anchored(Anchored::Yes),
            )
            .filter(|found| !found.is_empty())
            .map(|found| offsets(found.range()))
    })
}

/// A range of bytes as offsets.
fn offsets(range: Range<usize>) -> Range<u64> {
    let offset = |at: usize| u64::try_from(at).expect("an offset");
    offset(range.start)..offset(range.end)
}

/// Every match the finder gives over `pieces`.
fn found(finder: &mut Finder, pieces: &[&[u8]], from: u64) -> Vec<Range<u64>> {
    let mut found = Vec::new();
    finder
        .matches(
            &mut Pieces::new(pieces),
            from..u64::MAX,
            &Queries::new().begin(),
            |each| {
                found.push(each);
                ControlFlow::Continue(())
            },
        )
        .expect("a search");
    found
}

/// The finder and the reference of `pattern` with `case`, read as
/// `syntax`.
fn both(pattern: &str, syntax: Syntax, case: Case) -> (Finder, meta::Regex) {
    let finder = Finder::new(pattern, syntax, case).expect("a query");
    let insensitive = match case {
        Case::Sensitive => false,
        Case::Insensitive => true,
        Case::Smart => !pattern.chars().any(char::is_uppercase),
    };
    let written = match syntax {
        Syntax::Literal => regex_syntax_escaped(pattern),
        Syntax::Expression => pattern.to_owned(),
    };
    (finder, reference(&written, insensitive))
}

/// `literal` escaped for the reference, each character a class of its
/// own, so that the reference reads it as written without the search's
/// own escaping.
fn regex_syntax_escaped(literal: &str) -> String {
    literal
        .chars()
        .map(|character| match character {
            '\n' => r"\n".to_owned(),
            '\r' => r"\r".to_owned(),
            ' ' => r"\x20".to_owned(),
            other => format!("[{other}]"),
        })
        .collect()
}

/// The case modes, by a number.
fn case(number: u8) -> Case {
    match number % 3 {
        0 => Case::Sensitive,
        1 => Case::Insensitive,
        _ => Case::Smart,
    }
}

/// A literal's matches as a plain search finds them: each occurrence from
/// where the last ended.
fn plainly(text: &[u8], literal: &[u8]) -> Vec<Range<u64>> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(place) = text.get(at..).and_then(|rest| {
        rest.windows(literal.len())
            .position(|window| window == literal)
    }) {
        found.push(offsets(at + place..at + place + literal.len()));
        at += place + literal.len();
    }
    found
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R23.19. Technique: property, differential. Oracle: reference.
    #[test]
    fn an_expression_s_matches_over_any_chunks_are_the_flattened_text_s(
        text in text(),
        pattern in expression(),
        insensitive in any::<bool>(),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
        from in any::<usize>(),
    ) {
        let case = if insensitive { Case::Insensitive } else { Case::Sensitive };
        let (mut finder, regex) = both(&pattern, Syntax::Expression, case);
        let bytes = text.as_bytes();
        let pieces = cut(bytes, &cuts);
        prop_assert_eq!(found(&mut finder, &pieces, 0), referred(&regex, bytes, 0));
        let from = from % (bytes.len() + 1);
        let at = u64::try_from(from).expect("an offset");
        let ticket = Queries::new().begin();
        let next = finder.next(&mut Pieces::new(&pieces), at, Wrap::Stop, &ticket);
        prop_assert_eq!(next, Ok(referred(&regex, bytes, from).first().cloned()));
        let previous = finder.previous(&mut Pieces::new(&pieces), at, Wrap::Stop, &ticket);
        prop_assert_eq!(previous, Ok(referred_before(&regex, bytes, from)));
        let all = referred(&regex, bytes, 0);
        let shown = all.iter().map(|found| found.start).find(|start| *start >= at);
        let tally = finder.tally(&mut Pieces::new(&pieces), shown, &ticket);
        let ordinal = shown.map(|shown| all.iter().filter(|found| found.start <= shown).count());
        prop_assert_eq!(tally, Ok(Tally { count: Count::Exactly(all.len()), ordinal }));
    }

    /// Verifies: R23.19. Technique: property, differential. Oracle: reference.
    #[test]
    fn a_literal_s_matches_over_any_chunks_are_the_flattened_text_s(
        text in text(),
        literal in literal(),
        mode in any::<u8>(),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
        from in any::<usize>(),
    ) {
        let (mut finder, regex) = both(&literal, Syntax::Literal, case(mode));
        let bytes = text.as_bytes();
        let pieces = cut(bytes, &cuts);
        let all = referred(&regex, bytes, 0);
        prop_assert_eq!(&found(&mut finder, &pieces, 0), &all);
        if case(mode) == Case::Sensitive {
            prop_assert_eq!(&all, &plainly(bytes, literal.as_bytes()));
        }
        let from = from % (bytes.len() + 1);
        let at = u64::try_from(from).expect("an offset");
        let ticket = Queries::new().begin();
        // From any offset, the literal's own start clamp: the first match
        // there, and with a wrap the text's first where there is none.
        let after = referred(&regex, bytes, from).first().cloned();
        let next = finder.next(&mut Pieces::new(&pieces), at, Wrap::Stop, &ticket);
        prop_assert_eq!(next, Ok(after.clone()));
        let wrapped = finder.next(&mut Pieces::new(&pieces), at, Wrap::Around, &ticket);
        prop_assert_eq!(wrapped, Ok(after.or_else(|| all.first().cloned())));
        let previous = finder.previous(&mut Pieces::new(&pieces), at, Wrap::Stop, &ticket);
        prop_assert_eq!(previous, Ok(referred_before(&regex, bytes, from)));
        let shown = all.iter().map(|found| found.start).find(|start| *start >= at);
        let tally = finder.tally(&mut Pieces::new(&pieces), shown, &ticket);
        let ordinal = shown.map(|shown| all.iter().filter(|found| found.start <= shown).count());
        prop_assert_eq!(tally, Ok(Tally { count: Count::Exactly(all.len()), ordinal }));
    }
}
