// SPDX-License-Identifier: Apache-2.0

//! An item's identifier as `atomos status <item>` reads what a person types
//! (decision 0302; §7: every parser boundary): any text is read as one
//! item of the one table, or refused, never a panic. An identifier read is
//! written as the very text it was read from and reads back as itself; its
//! row is one of the table, its subject there exactly where its row has
//! one, and its identifier without the subject a prefix of the text. A
//! refusal of no row keeps the text whole; one of a row without its
//! subject's name names that row's pattern.

use atomos_status::table::{ALL, ItemId, Unnamed};

/// One run: the input, where it is text, read as an identifier.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match ItemId::read(text) {
        Ok(id) => {
            assert_eq!(id.to_string(), text);
            assert_eq!(ItemId::read(&id.to_string()), Ok(id.clone()));
            assert!(ALL.iter().any(|spec| std::ptr::eq(*spec, id.spec())));
            assert_eq!(id.subject().is_some(), id.spec().subject.is_some());
            assert!(text.starts_with(&id.withheld()));
            if let Some(subject) = id.subject() {
                assert!(!subject.is_empty());
                assert_eq!(text, format!("{}.{subject}", id.withheld()));
            }
        }
        Err(Unnamed::Unknown { identifier }) => assert_eq!(identifier, text),
        Err(Unnamed::Subject { pattern }) => {
            assert!(ALL.iter().any(|spec| spec.subject.is_some() && spec.pattern() == pattern));
        }
        Err(Unnamed::Single { pattern }) => {
            panic!("{text:?} was refused as a subject of the single row {pattern}");
        }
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
        eprintln!("read_status_item: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
