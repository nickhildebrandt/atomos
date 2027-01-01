// SPDX-License-Identifier: Apache-2.0

//! An RFC 9535 `JSONPath` query as `atomos-jsonpath` reads it: the input up
//! to its first NUL byte, which no query can hold unescaped, is the query,
//! and what follows, if it is JSON, the document it selects from (a small
//! fixed one otherwise). Any text ends in a query or a refusal, never in a
//! panic; a query read writes back the very text it was read from; its
//! selection ends within the bound of work given it, in nodes or in the
//! bound exceeded; and the Normalized Path of each node it selects, read
//! back as a query, is a singular one that selects that node alone.
//!
//! Checksums: none.

use atomos_json::Value;
use atomos_jsonpath::{LONGEST_QUERY, Query};

/// The work a selection is given: small, so that a run stays far below
/// AFL's time limit whatever the query asks for.
const WORK: u64 = 100_000;

/// The document when the input holds none: something of every kind of
/// value, nested, with a name to escape.
const DOCUMENT: &str =
    r#"{"a":[1,2.5,"x",null,true,{"b":[]}],"b":{"a":"ab","c":[0,-1e3]},"'\n":{}}"#;

/// Whether the query `text` is a singular query (RFC 9535, section
/// 2.3.5.1), as the reader tells one: a comparison takes a singular query
/// alone, so `text` compared is read where it is one. None where the
/// comparison would pass the longest query.
fn singular(text: &str) -> Option<bool> {
    let compared = format!("$[?{text} == 0]");
    (compared.len() <= LONGEST_QUERY).then(|| Query::read(&compared).is_ok())
}

/// One run: the query read, written back, selected from the document, and
/// each node's Normalized Path read back and selected.
fn exercise(data: &[u8]) {
    let (text, rest) = match data.iter().position(|byte| *byte == 0) {
        Some(end) => (&data[..end], &data[end + 1..]),
        None => (data, &[][..]),
    };
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let Ok(query) = Query::read(text) else {
        return;
    };
    assert_eq!(query.to_string(), text);
    let document: Value = atomos_json::from_slice(rest)
        .unwrap_or_else(|_| atomos_json::from_str(DOCUMENT).expect("the fixed document is JSON"));
    let Ok(nodes) = query.select_within(&document, WORK) else {
        return;
    };
    if singular(text) == Some(true) {
        assert!(
            nodes.len() <= 1,
            "a singular query selects at most one node"
        );
    }
    for node in &nodes {
        assert!(atomos_jsonpath::equal(node.value, node.value));
        let path = node.path.to_string();
        match Query::read(&path) {
            Ok(again) => {
                assert_ne!(singular(&path), Some(false), "{path} is a singular query");
                let found = again
                    .select(&document)
                    .expect("a Normalized Path selects within the bound");
                assert_eq!(found.len(), 1, "{path} selects one node");
                assert_eq!(found[0].path, node.path);
                assert!(
                    std::ptr::eq(found[0].value, node.value),
                    "{path} selects its node"
                );
            }
            Err(refusal) => assert!(path.len() > LONGEST_QUERY, "{path} is refused: {refusal}"),
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
