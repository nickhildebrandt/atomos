// SPDX-License-Identifier: Apache-2.0

//! The rows the pooler reads off its database servers' answers (decision
//! 0158; §7: every parser boundary -- a server's answer is bytes from the
//! other end of a socket): a session's state read back (`carry::read`), the
//! catalogue's rows (`catalogue::Row::read`, then judged whole by
//! `Catalogue::of`) and the fence's word for a transaction
//! (`fence::Status::read`).
//!
//! The input's first byte names the reader; the rest are rows, one a line,
//! their values apart by tabs, `\N` a NULL -- as COPY's text format writes
//! them. Each reader reads a row or refuses it, never panics, and what it
//! reads is held to an oracle written from the query's columns, not from
//! the reader: a row read is a row of the query's shape, and a row of that
//! shape is read.

use std::collections::{BTreeMap, BTreeSet};

use atomos_pooler::carry;
use atomos_pooler::catalogue::{Catalogue, Opaque, Row};
use atomos_pooler::fence::{PROBE, Status};

/// A value as COPY's text format writes it: `\N` is NULL.
fn value(text: &[u8]) -> Option<&[u8]> {
    (text != b"\\N").then_some(text)
}

/// `text` as rows of values.
fn rows(text: &[u8]) -> Vec<Vec<Option<&[u8]>>> {
    text.split(|byte| *byte == b'\n')
        .map(|line| line.split(|byte| *byte == b'\t').map(value).collect())
        .collect()
}

/// Whether `text` is an object identifier as PostgreSQL writes `oid` as
/// text: one to ten decimal digits, no sign, no leading zero but in `0`
/// itself, at most 4294967295 (`oid` is unsigned 32-bit).
fn oid(text: Option<&[u8]>) -> bool {
    text.is_some_and(|digits| {
        (1..=10).contains(&digits.len())
            && digits.iter().all(u8::is_ascii_digit)
            && (digits == b"0" || digits[0] != b'0')
            && digits
                .iter()
                .fold(0_u64, |value, digit| value * 10 + u64::from(digit - b'0'))
                <= u64::from(u32::MAX)
    })
}

/// Whether `text` is there and UTF-8.
fn words(text: Option<&[u8]>) -> bool {
    text.is_some_and(|bytes| std::str::from_utf8(bytes).is_ok())
}

/// The session's state read back: each row its kind, name and value
/// (`carry::snapshot`'s three columns).
fn state(rows: &[Vec<Option<&[u8]>>]) {
    let owned: Vec<Vec<Option<Vec<u8>>>> = rows
        .iter()
        .map(|row| row.iter().map(|value| value.map(<[u8]>::to_vec)).collect())
        .collect();
    // Oracle: the snapshot's rows are three values, a kind of 1, 2 or 3 and
    // a name. A setting's value (kinds 1 and 2) is taken under its name in
    // lower case, which is UTF-8; a setting asked for by name may have none
    // (kind 2, NULL), and a statement (kind 3) has its text.
    let shaped = rows.iter().all(|row| match row.as_slice() {
        [Some(b"1" | b"2"), name, Some(_)] => words(*name),
        [Some(b"2"), Some(_), None] | [Some(b"3"), Some(_), Some(_)] => true,
        _ => false,
    });
    let read = carry::read(&owned);
    assert_eq!(
        read.is_some(),
        shaped,
        "read exactly where the rows are the snapshot's"
    );
    let Some(readback) = read else {
        return;
    };
    let named = |kinds: &[&[u8]]| -> BTreeSet<Vec<u8>> {
        rows.iter()
            .filter(
                |row| matches!(row.as_slice(), [Some(kind), _, Some(_)] if kinds.contains(kind)),
            )
            .filter_map(|row| row.get(1).copied().flatten())
            .map(<[u8]>::to_vec)
            .collect()
    };
    let statements = named(&[b"3"]);
    for name in readback.state.prepared.keys() {
        assert!(statements.contains(name), "a statement no row named");
    }
    let settings: BTreeSet<Vec<u8>> = named(&[b"1", b"2"])
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    for name in readback.state.settings.keys() {
        assert!(
            settings.contains(name.as_bytes()),
            "a setting is a row's name, in lower case"
        );
    }
}

/// The catalogue's rows: each read on its own, then all judged.
fn catalogue(rows: &[Vec<Option<&[u8]>>]) {
    let mut read = Vec::new();
    for row in rows {
        // Oracle: `catalogue::QUERY`'s `SELECT`s -- six columns, the kind's
        // literal first, `oid` and `boolean` cast to text, a name and a
        // language as UTF-8 text, NULL where a `SELECT` writes NULL.
        let shaped = match row.as_slice() {
            [
                Some(b"routine"),
                object,
                name,
                language,
                Some(b"true" | b"false"),
                _,
            ] => oid(*object) && words(*name) && words(*language),
            [Some(b"edge"), from, to, None, None, None] => oid(*from) && oid(*to),
            [Some(b"depended"), object, None, None, None, None] => oid(*object),
            [Some(b"implicit"), None, None, None, None, _] => true,
            _ => false,
        };
        let one = Row::read(row);
        assert_eq!(
            one.is_some(),
            shaped,
            "read exactly where the row is the query's"
        );
        read.extend(one);
    }
    judged(&read);
}

/// The verdict on rows read, held to what the catalogue's contract says of
/// it (`catalogue`'s module: what is sensitive and what changes the
/// catalogue), never to its own code.
fn judged(rows: &[Row]) {
    let catalogue = Catalogue::of(rows);
    // Each routine by its identifier, where one row alone names it and no
    // other routine has its name: the rules below speak of routines.
    let mut routines: BTreeMap<u32, Vec<(String, bool, bool)>> = BTreeMap::new();
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    for row in rows {
        if let Row::Routine {
            oid,
            name,
            extension,
            body,
            ..
        } = row
        {
            let name = name.to_ascii_lowercase();
            *names.entry(name.clone()).or_default() += 1;
            routines
                .entry(*oid)
                .or_default()
                .push((name, *extension, body.is_some()));
        }
    }
    let unique = |oid: &u32| -> Option<&str> {
        match routines.get(oid)?.as_slice() {
            [(name, ..)] if names.get(name) == Some(&1) => Some(name),
            _ => None,
        }
    };
    // What the verdict names is a routine of the rows: lowercase names.
    for name in catalogue.sensitive.iter().chain(&catalogue.changing) {
        assert!(names.contains_key(name), "{name} names no routine read");
    }
    // A routine whose body the pooler does not read (the query writes NULL
    // for any but SQL, PL/pgSQL and an aggregate) and that no extension
    // installed is sensitive, and may change the catalogue.
    for (oid, rows) in &routines {
        if let (Some(name), [(_, false, false)]) = (unique(oid), rows.as_slice()) {
            assert!(catalogue.sensitive.contains(name), "{name} is unread");
            assert!(catalogue.changing.contains(name), "{name} is unread");
        }
    }
    // To a fixed point: a routine that depends on a sensitive one is
    // sensitive.
    for row in rows {
        if let Row::Edge { from, to } = row
            && let (Some(from), Some(to)) = (unique(from), unique(to))
            && catalogue.sensitive.contains(to)
        {
            assert!(catalogue.sensitive.contains(from), "{from} depends on {to}");
        }
    }
    // A catalogue read is never one not yet read.
    assert_ne!(catalogue.opaque, Some(Opaque::Unread));
}

/// The words the fence's probe writes in its first column: its own `CASE`'s
/// literal, `unfinished`, and what `pg_xact_status` returns -- `committed`,
/// `aborted` and `in progress` (PostgreSQL's documentation, "Transaction ID
/// and Snapshot Information Functions") -- or NULL.
const PROBED: [Option<&[u8]>; 5] = [
    Some(b"unfinished"),
    Some(b"committed"),
    Some(b"aborted"),
    Some(b"in progress"),
    None,
];

/// The fence's word for a transaction: the probe's first column.
fn status(word: Option<&[u8]>) {
    assert!(PROBE.contains("'unfinished'") && PROBE.contains("pg_xact_status("));
    // Oracle: exactly the probe's words are read, and no two alike.
    assert_eq!(
        Status::read(word).is_some(),
        PROBED.contains(&word),
        "{word:?}"
    );
    let distinct: BTreeSet<Status> = PROBED
        .iter()
        .filter_map(|word| Status::read(*word))
        .collect();
    assert_eq!(distinct.len(), PROBED.len(), "each word its own status");
}

/// One run: the reader the first byte names, over the rows that follow.
fn exercise(data: &[u8]) {
    let Some((&which, text)) = data.split_first() else {
        return;
    };
    let rows = rows(text);
    match which % 3 {
        0 => state(&rows),
        1 => catalogue(&rows),
        _ => {
            for row in &rows {
                status(row.first().copied().flatten());
            }
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_pooler_rows: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
