// SPDX-License-Identifier: Apache-2.0

//! What the tests of atomos-jsonpath share: a fixture held to its pin, a
//! query read or the test failed with its refusal, and the nodes a query
//! selects as the texts of their paths and their values.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_json::Value;
use atomos_jsonpath::Query;

/// No node: what a query that selects nothing selects.
pub(crate) const NONE: [&str; 0] = [];

/// The SHA-256 of `bytes`, in hexadecimal.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// The hash a `SHA256SUMS` text pins `name` to.
pub(crate) fn pinned<'a>(sums: &'a str, name: &str) -> &'a str {
    sums.lines()
        .find_map(|line| {
            let (hash, file) = line.split_once("  ")?;
            (file == name).then_some(hash)
        })
        .unwrap_or_else(|| panic!("SHA256SUMS has no line for {name}"))
}

/// `text` read as a query, or the test failed with why it was refused.
pub(crate) fn query(text: &str) -> Query {
    Query::read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// The nodes `text` selects of `document`, each as its Normalized Path's
/// text and its value.
pub(crate) fn selected(text: &str, document: &Value) -> Vec<(String, Value)> {
    query(text)
        .select(document)
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
        .into_iter()
        .map(|node| (node.path.to_string(), node.value.clone()))
        .collect()
}

/// The paths of the nodes `text` selects of `document`, as texts.
pub(crate) fn paths(text: &str, document: &Value) -> Vec<String> {
    selected(text, document)
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

/// The refusal of `text` as a query, said; the test failed where it is
/// read.
pub(crate) fn refusal(text: &str) -> String {
    match Query::read(text) {
        Ok(query) => panic!("{text} was read, as {query:?}"),
        Err(error) => error.to_string(),
    }
}
