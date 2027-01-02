// SPDX-License-Identifier: Apache-2.0

//! The effective switches' record of what `gn args <dir> --list --json`
//! prints of a GN build, as `atomos_recipe::effective` reads it (brief
//! chromiumbuild): a file a GN recipe's build captures, which the plan holds
//! every switch the recipe asks to (CONTRIBUTING.md 7: every parser
//! boundary). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a record read holds a request made of its own entries: the check
//!   refuses nothing a record says;
//! - every entry's key is an identifier, as GN names an argument;
//! - a record whose arguments are said again in another order is the same
//!   record: the entries are keyed by name, never by place.
//!
//! Its seed is Chromium 159.0.8154.112's, of the lab's build directory
//! `out/A` generated with its recipe's arguments on a build VM; a test holds
//! it equal to the fixture.
//!
//! Checksums: none.

use atomos_recipe::effective::{Format, Requested, differences};

/// The record's format.
const FORMAT: Format = Format::Gn;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = FORMAT.read(&text);
    assert_eq!(
        first,
        FORMAT.read(&text),
        "read, or refused, the same each time"
    );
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
        effective.entries.keys().all(|key| {
            key.bytes()
                .next()
                .is_some_and(|byte| !byte.is_ascii_digit())
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }),
        "every key is an identifier"
    );
    // The same arguments in the reverse order: the same entries.
    let Ok(atomos_json::Value::Array(mut arguments)) = atomos_json::from_str(&text) else {
        return;
    };
    arguments.reverse();
    let reversed = atomos_json::to_string(&atomos_json::Value::Array(arguments))
        .expect("a value read is written");
    assert_eq!(
        FORMAT.read(&reversed).map(|read| read.entries),
        Ok(effective.entries),
        "the arguments in another order are the same record"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
