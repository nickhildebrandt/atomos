// SPDX-License-Identifier: Apache-2.0

//! The effective switches' record of what `cargo tree --prefix none
//! --format '{p}\t{f}'` prints, as `atomos_recipe::effective` reads it
//! (brief recipeeffective, item 2): a file a cargo recipe's build captures,
//! which the plan holds every switch the recipe asks to (CONTRIBUTING.md 7:
//! every parser boundary). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - the one reader of cargo tree's answer (`atomos_cargo::tree`) reads it
//!   as the record does: the root's features are the record's entries, and
//!   a record is refused where the tree reads only for a feature said
//!   twice;
//! - a record read holds a request made of its own entries: the check
//!   refuses nothing a record says;
//! - no entry's key is empty.
//!
//! Its seed is zlib-rs 0.6.10's, with its recipe's features on a build VM,
//! a test holding it equal to the fixture.
//!
//! Checksums: none.

use atomos_recipe::effective::{Format, Requested, differences};

/// The record's format.
const FORMAT: Format = Format::Cargo;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = FORMAT.read(&text);
    assert_eq!(
        first,
        FORMAT.read(&text),
        "read, or refused, the same each time"
    );
    // The one reader of cargo tree's answer reads it as the record does:
    // the root's features are the record's entries, and the record refuses
    // what the tree reads only where the root says a feature twice.
    if let Ok(rows) = atomos_cargo::tree::read(&text) {
        let said: Vec<&str> = rows
            .first()
            .map(|root| {
                root.features
                    .split(',')
                    .filter(|feature| !feature.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let once: std::collections::BTreeSet<&str> = said.iter().copied().collect();
        match (&first, rows.is_empty()) {
            (Ok(effective), false) => assert!(
                effective
                    .entries
                    .keys()
                    .map(String::as_str)
                    .eq(once.iter().copied()),
                "the root's features are the record's entries"
            ),
            (Err(_), false) => assert_ne!(said.len(), once.len(), "refused only for a twice"),
            (result, true) => assert!(result.is_err(), "no root, no record"),
        }
    }

    let Ok(effective) = first else {
        return;
    };
    let own: Vec<Requested> = effective
        .entries
        .iter()
        .map(|(key, value)| Requested {
            switch: key.clone(),
            key: key.clone(),
            value: Some(value.clone()),
        })
        .collect();
    assert!(
        differences(FORMAT, &own, &effective).is_empty(),
        "a record holds its own entries"
    );
    assert!(
        effective.entries.keys().all(|key| !key.is_empty()),
        "no key is empty"
    );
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
        eprintln!("read_cargo_tree: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
