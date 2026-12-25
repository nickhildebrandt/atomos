// SPDX-License-Identifier: GPL-3.0-or-later

//! The table of places, read by `atomos-places` (CONTRIBUTING.md 7: every
//! parser boundary; decision 0108), and the search over it that the Clocks
//! and the Weather hand a person's text to (decision 0206). The first byte
//! chooses; what is checked, and nothing more:
//!
//! - `0`: the rest as a table of places, through `Table::read`: it reads or
//!   fails naming a line within the text, never panics; a table that reads
//!   finds each of its places by its identifier;
//! - `1`: the rest as a search of the embedded table, and as a place's
//!   identifier: the search returns its limit, chosen by the second byte,
//!   at most, nothing for a query with no word, and only places one of
//!   whose names -- or, for a city, whose state's or country's -- holds
//!   every word of the query, as the desktop's one matching finds it
//!   (decision 0205); an identifier found is the one asked for.
//!
//! `Table::read` borrows its places from a text that lives as long as the
//! program, so the text of a run is leaked: AFL's persistent loop starts a
//! new process every thousand runs, which bounds what a process leaks.
//!
//! Checksums: none.

use atomos_matching::{Candidate, Pattern};
use atomos_places::{Kind, Name, QUERY_LIMIT, Table};

/// The rest as a table of places.
fn read_table(rest: &[u8]) {
    let text: &'static str = Box::leak(String::from_utf8_lossy(rest).into_owned().into_boxed_str());
    match Table::read(text) {
        Ok(table) => {
            for place in table.places() {
                let found = table.find(place.identifier).map(|found| found.identifier);
                assert_eq!(
                    found,
                    Some(place.identifier),
                    "a place is found by its identifier"
                );
            }
        }
        Err(error) => {
            let lines = text.lines().count().max(1);
            let said = error.to_string();
            if let Some(line) = said
                .strip_prefix("line ")
                .and_then(|after| after.split(':').next())
                .and_then(|number| number.parse::<usize>().ok())
            {
                assert!(line >= 1 && line <= lines, "line {line} of {lines}");
            }
        }
    }
}

/// A name in English: a reader without a catalogue.
fn english(name: &Name) -> String {
    name.english.to_owned()
}

/// The rest as a search and as an identifier, the second byte choosing the
/// search's limit.
fn search(rest: &[u8]) {
    let Ok(table) = Table::embedded() else {
        panic!("the embedded table reads");
    };
    let limit = usize::from(rest.first().copied().unwrap_or(12) % 24);
    let query = String::from_utf8_lossy(rest.get(1..).unwrap_or_default()).into_owned();
    let found = table.search(&query, &english, limit);
    assert!(
        found.len() <= limit,
        "{} places for a limit of {limit}",
        found.len()
    );
    let cut: String = query.chars().take(QUERY_LIMIT).collect();
    let pattern = Pattern::new(&cut);
    assert!(
        pattern.is_some() || found.is_empty(),
        "a query with no word finds nothing"
    );
    for place in found {
        let Some(pattern) = pattern.as_ref() else {
            break;
        };
        let holds = |name: Option<Name>| {
            name.is_some_and(|name| pattern.contained(&Candidate::new(name.english)).is_some())
        };
        assert!(
            holds(Some(place.name))
                || (place.kind == Kind::City && (holds(place.state) || holds(place.country))),
            "{} matches {query:?}",
            place.identifier
        );
    }
    if let Some(place) = table.find(&query) {
        assert_eq!(place.identifier, query, "an identifier finds its own place");
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        read_table(rest);
    } else {
        search(rest);
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_places_table: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
