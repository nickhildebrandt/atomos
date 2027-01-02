// SPDX-License-Identifier: Apache-2.0

//! Verifies: R23.19. Technique: fuzz, property. Oracle: relation.
//!
//! The one search over chunked text (`atomos-find`, decision 0453), as the
//! Console's history and the Text Editor's documents are searched: any
//! query typed, read as a literal or an expression with any case, over any
//! bytes a program wrote, cut into chunks two ways, the second with an
//! empty chunk after each. No query or text makes it panic or run without
//! end; a query it refuses is said; and over each cutting it gives the
//! same matches, each not empty, in order, apart and within the text, its
//! next match from the start the first of them, the one before the end
//! there where they are and beginning at or after the last of them, and
//! its count theirs.
//!
//! The input: its first byte chooses the syntax (its lowest bit) and the
//! case (the rest, modulo three), the second the two cuttings' chunk
//! lengths (one to sixteen bytes each, by its low and its high half), the
//! third the query's length (up to 31 bytes); then the query, read as
//! UTF-8 with each fault replaced, and the text.
//!
//! Checksums: none.

use std::ops::{ControlFlow, Range};

use atomos_find::{CAP, Count, Finder, Pieces, Queries, Tally, Wrap};
use atomos_patterns::query::{Case, Syntax};

/// What one cutting gives: every match, the next from the start, the one
/// before the end, the count.
type Found = (
    Vec<Range<u64>>,
    Option<Range<u64>>,
    Option<Range<u64>>,
    Tally,
);

/// The search of `finder` over `text` cut into chunks of `length`, each
/// followed by an empty one where `hollow`.
fn searched(finder: &mut Finder, text: &[u8], length: usize, hollow: bool) -> Found {
    let pieces: Vec<&[u8]> = text
        .chunks(length)
        .flat_map(|piece| [piece, <&[u8]>::default()])
        .filter(|piece| hollow || !piece.is_empty())
        .collect();
    let ticket = Queries::new().begin();
    let mut all = Vec::new();
    finder
        .matches(&mut Pieces::new(&pieces), 0..u64::MAX, &ticket, |found| {
            all.push(found);
            ControlFlow::Continue(())
        })
        .expect("a search no query replaced");
    let end = u64::try_from(text.len()).expect("a length");
    let next = finder
        .next(&mut Pieces::new(&pieces), 0, Wrap::Stop, &ticket)
        .expect("a search");
    let previous = finder
        .previous(&mut Pieces::new(&pieces), end, Wrap::Around, &ticket)
        .expect("a search");
    let tally = finder
        .tally(&mut Pieces::new(&pieces), None, &ticket)
        .expect("a search");
    let mut at = 0;
    for found in &all {
        assert!(found.start < found.end, "an empty match");
        assert!(at <= found.start, "matches out of order or overlapping");
        assert!(found.end <= end, "a match past the text");
        at = found.end;
    }
    assert_eq!(
        next,
        all.first().cloned(),
        "the next match is not the first"
    );
    if let Some(previous) = &previous {
        assert!(previous.start < previous.end && previous.end <= end);
    }
    assert_eq!(
        previous.is_some(),
        !all.is_empty(),
        "a match before the end missed"
    );
    if let (Some(previous), Some(last)) = (&previous, all.last()) {
        assert!(
            previous.start >= last.start,
            "the one before the end begins too early"
        );
    }
    let count = if all.len() > CAP {
        Count::MoreThan(CAP)
    } else {
        Count::Exactly(all.len())
    };
    assert_eq!(tally.count, count, "the count is not the matches'");
    (all, next, previous, tally)
}

/// One run.
fn exercise(data: &[u8]) {
    let [choice, lengths, size, rest @ ..] = data else {
        return;
    };
    let size = usize::from(size % 32).min(rest.len());
    let (query, text) = rest.split_at(size);
    let query = String::from_utf8_lossy(query);
    let syntax = if choice & 1 == 0 {
        Syntax::Literal
    } else {
        Syntax::Expression
    };
    let case = match (choice >> 1) % 3 {
        0 => Case::Sensitive,
        1 => Case::Insensitive,
        _ => Case::Smart,
    };
    let mut finder = match Finder::new(&query, syntax, case) {
        Ok(finder) => finder,
        Err(refused) => {
            assert!(!atomos_error::said(&refused).is_empty());
            return;
        }
    };
    let one = searched(&mut finder, text, 1 + usize::from(lengths & 15), false);
    let two = searched(&mut finder, text, 1 + usize::from(lengths >> 4), true);
    assert_eq!(one, two, "two cuttings of one text searched apart");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
