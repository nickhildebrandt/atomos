// SPDX-License-Identifier: GPL-3.0-or-later

//! What the atomos Clocks reads from outside, read by
//! `atomos-clocks-model` (CONTRIBUTING.md 7: every parser boundary; rules
//! R18.2). The first byte chooses; what is checked, and nothing more:
//!
//! - `0`: the rest as a table of places, through `Table::read`: it reads or
//!   fails naming a line within the text, never panics; a table that reads
//!   finds each of its places by its identifier;
//! - `1`: the rest decoded as a record -- keys and typed values, the
//!   encoding below -- through `record::alarm`, `record::timer` and
//!   `record::stopwatch`: each refuses or reads, never panics, and what
//!   reads is written and reads back equal -- a timer read and written at
//!   one moment --; a stopwatch read holds no more
//!   laps than the limit, and the moment it started exactly while it runs;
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

use atomos_clocks_model::Timestamp;
use atomos_clocks_model::locations::{Kind, Name, Table};
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record::{self, Value};
use atomos_clocks_model::stopwatch::{LAP_LIMIT, State};
use atomos_matching::{Candidate, Pattern};

/// The keys an entry's first byte chooses from: every key of the three
/// records, and one of none (`colour`, kept at its index so that the
/// corpus's entries keep their keys).
const KEYS: [&str; 21] = [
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
    "state",
    "counted",
    "started-boot",
    "started",
    "started-wall",
    "laps",
    "remaining",
    "ends-boot",
    "ends",
    "ends-wall",
];

/// The moment a timer is read and written at: a boot of its own, a day
/// into it, at the start of 2026.
fn now() -> Moment {
    Moment {
        boot: "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b".to_owned(),
        since_boot: std::time::Duration::from_secs(86_400),
        wall: Timestamp::from_second(1_767_225_600).unwrap_or(Timestamp::UNIX_EPOCH),
    }
}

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
    let now = now();
    if let Ok(timer) = record::timer(&entries, &now) {
        let again = record::timer(&record::timer_record(&timer, &now), &now);
        assert_eq!(again.ok(), Some(timer), "a timer written reads back equal");
    }
    if let Ok(named) = record::stopwatch(&entries) {
        assert!(named.kept.laps.len() <= LAP_LIMIT, "laps within the limit");
        assert_eq!(
            named.kept.started.is_some(),
            named.kept.state == State::Running,
            "a start exactly while it runs"
        );
        let again = record::stopwatch(&record::stopwatch_record(&named));
        assert_eq!(
            again.ok(),
            Some(named),
            "a stopwatch written reads back equal"
        );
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
    let pattern = Pattern::new(&cut);
    assert!(
        pattern.is_some() || found.is_empty(),
        "a query with no word finds nothing"
    );
    for place in found {
        let Some(pattern) = pattern.as_ref() else {
            break;
        };
        let by_country = place.kind == Kind::City
            && place.country.is_some_and(|country| {
                pattern
                    .contained(&Candidate::new(country.english))
                    .is_some()
            });
        assert!(
            pattern
                .contained(&Candidate::new(place.name.english))
                .is_some()
                || by_country,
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
