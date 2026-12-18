// SPDX-License-Identifier: GPL-3.0-or-later

//! What the atomos Clocks reads from outside, read by
//! `atomos-clocks-model` (CONTRIBUTING.md 7: every parser boundary; rules
//! R18.2). The first byte chooses; what is checked, and nothing more:
//!
//! - `0`: the rest as a table of places, through `Table::read`: it reads or
//!   fails naming a line within the text, never panics; a table that reads
//!   finds each of its places by its identifier;
//! - `1`: the rest decoded as a record of the settings -- keys and typed
//!   values, the encoding below -- through `record::alarm` and
//!   `record::timer`: each refuses or reads, never panics, and what reads
//!   is written and reads back equal;
//! - `2`: the rest as a search of the embedded table, and as a world
//!   clock's identifier: the search returns its limit, chosen by the second
//!   byte, at most, and only places whose names -- or, for a city, whose
//!   country's -- hold the query; an identifier found is the one asked for.
//!
//! A record's encoding: entries one after the other, each a key byte (an
//! index into `KEYS`), a type byte (`% 4`: a string, a number, an array of
//! numbers, another type) and its payload: a string or a type string is a
//! length byte and that many bytes; a number is one byte, signed, or `0x7f`
//! and eight bytes little-endian; an array is a count byte (`% 16`) and as
//! many numbers.
//!
//! `Table::read` borrows its places from a text that lives as long as the
//! program, so the text of a run is leaked: AFL's persistent loop starts a
//! new process every thousand runs, which bounds what a process leaks.

use atomos_clocks_model::locations::{Kind, Name, Table, folded};
use atomos_clocks_model::record::{self, Value};

/// The keys an entry's first byte chooses from: every key of the two
/// records, and one of neither.
const KEYS: [&str; 11] = [
    "id",
    "name",
    "hour",
    "minute",
    "days",
    "ring-time",
    "snooze-minutes",
    "ring-minutes",
    "sound",
    "duration",
    "colour",
];

/// The bytes of a run, read from the front.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    /// The next byte, if any.
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    /// The next `count` bytes, as many as there are.
    fn take(&mut self, count: usize) -> &[u8] {
        let (taken, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        taken
    }

    /// A number: one byte, signed, or `0x7f` and eight bytes.
    fn number(&mut self) -> Option<i64> {
        let first = self.byte()?;
        if first == 0x7f {
            let mut bytes = [0; 8];
            for (place, byte) in bytes.iter_mut().zip(self.take(8)) {
                *place = *byte;
            }
            Some(i64::from_le_bytes(bytes))
        } else {
            Some(i64::from(i8::from_le_bytes([first])))
        }
    }

    /// A text of a length byte and that many bytes.
    fn text(&mut self) -> Option<String> {
        let length = usize::from(self.byte()?);
        Some(String::from_utf8_lossy(self.take(length)).into_owned())
    }

    /// One entry of a record.
    fn entry(&mut self) -> Option<(String, Value)> {
        let key = KEYS[usize::from(self.byte()?) % KEYS.len()].to_owned();
        let value = match self.byte()? % 4 {
            0 => Value::Text(self.text()?),
            1 => Value::Integer(self.number()?),
            2 => {
                let count = self.byte()? % 16;
                Value::Integers((0..count).map_while(|_| self.number()).collect())
            }
            _ => Value::Other(self.text()?),
        };
        Some((key, value))
    }
}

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

/// The rest as a record of each kind.
fn read_records(rest: &[u8]) {
    let mut bytes = Bytes(rest);
    let mut entries = Vec::new();
    while let Some(entry) = bytes.entry() {
        entries.push(entry);
    }
    if let Ok(alarm) = record::alarm(&entries) {
        let again = record::alarm(&record::alarm_record(&alarm));
        assert_eq!(again.ok(), Some(alarm), "an alarm written reads back equal");
    }
    if let Ok(timer) = record::timer(&entries) {
        let again = record::timer(&record::timer_record(&timer));
        assert_eq!(again.ok(), Some(timer), "a timer written reads back equal");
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
    let cut: String = query
        .chars()
        .take(atomos_clocks_model::locations::QUERY_LIMIT)
        .collect();
    let folded_query = folded(&cut);
    let folded_query = folded_query.trim();
    for place in found {
        let by_country = place.kind == Kind::City
            && place
                .country
                .is_some_and(|country| folded(country.english).contains(folded_query));
        assert!(
            folded(place.name.english).contains(folded_query) || by_country,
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
    match selector % 3 {
        0 => read_table(rest),
        1 => read_records(rest),
        _ => search(rest),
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
        eprintln!("read_clocks_records: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
