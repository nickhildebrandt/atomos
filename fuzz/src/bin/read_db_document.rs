// SPDX-License-Identifier: Apache-2.0

//! A `jsonb` column's document as a service reads it (DAS-700, DAS-701;
//! roadmap M5.29; §7: every parser boundary -- a column's bytes come from
//! the database, which any role that writes the column fills): `jsonb`'s
//! binary form, a version byte and the text, read into a document's type
//! and held to be the very document the type writes.
//!
//! Whatever the bytes are, the reader reads a document or refuses them,
//! never panics, and what it reads is held to oracles not its own: a
//! document read began with version 1, is JSON as atomos-json reads any
//! value, and has the shape of the type read by hand from that value --
//! every member and no other, each of its kind; its type's own reading of
//! the text reads the same value,
//! and the document read is one its type makes anew and reads back as
//! itself -- written within its column's bound, or refused for its length
//! alone; no string of it holds U+0000, which `jsonb` refuses.
//!
//! Checksums: none.

use atomos_db::document::{Document, Documented, Fault, LARGEST, printed_length};
use serde::{Deserialize, Serialize};

/// A document of every kind of JSON value a service's type holds: a
/// string, a list, an integer, a number with a fraction, a nested record,
/// and a member that may be null.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// A string.
    name: String,
    /// A list of strings.
    tags: Vec<String>,
    /// An integer.
    count: i64,
    /// A number with a fraction.
    ratio: f64,
    /// A nested record, or none.
    limit: Option<Limit>,
}

/// A nested record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    /// A truth value.
    enabled: bool,
    /// An unsigned integer.
    most: u32,
}

impl Documented for Settings {
    const TABLE: &'static str = "settings";
    const COLUMN: &'static str = "document";
    const BOUND: usize = LARGEST;
}

/// Whether `tree` has the shape of a [`Settings`] its type writes, read by
/// hand from the JSON's tree and not by the type's reader: every member,
/// and no other, each of its kind.
fn shaped(tree: &atomos_json::Value) -> bool {
    let Some(members) = tree.as_object() else {
        return false;
    };
    let named: Vec<&str> = members.keys().map(String::as_str).collect();
    let mut sorted = named.clone();
    sorted.sort_unstable();
    sorted == ["count", "limit", "name", "ratio", "tags"]
        && members["name"].is_string()
        && members["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().all(atomos_json::Value::is_string))
        && members["count"].is_i64()
        && members["ratio"].is_number()
        && (members["limit"].is_null()
            || members["limit"].as_object().is_some_and(|limit| {
                limit.len() == 2
                    && limit
                        .get("enabled")
                        .is_some_and(atomos_json::Value::is_boolean)
                    && limit
                        .get("most")
                        .and_then(atomos_json::Value::as_u64)
                        .is_some_and(|most| u32::try_from(most).is_ok())
            }))
}

/// One run: read the column's bytes, and hold what is read.
fn exercise(data: &[u8]) {
    let Ok(document) = Document::<Settings>::read(data) else {
        return;
    };
    let (version, text) = data.split_first().expect("a document read has its version");
    assert_eq!(*version, 1);
    let tree: atomos_json::Value = atomos_json::from_slice(text).expect("a document read is JSON");
    let own: Settings = atomos_json::from_slice(text).expect("its type reads it");
    assert_eq!(&own, document.value());
    assert!(
        shaped(&tree),
        "a document read has every member and no other"
    );
    let read_text = std::str::from_utf8(text).expect("a document read is UTF-8");
    assert!(
        printed_length(read_text).is_some(),
        "a document read holds no U+0000"
    );
    match Document::new(own.clone()) {
        Ok(anew) => {
            let back = Document::<Settings>::read(&anew.write()).expect("written, read back");
            assert_eq!(back.value(), &own);
        }
        Err(refused) => {
            let written = atomos_json::to_string(&own).expect("its text");
            assert!(
                matches!(refused.fault, Fault::Over { length, bound }
                    if bound == LARGEST && printed_length(&written) == Some(length)),
                "{refused}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
