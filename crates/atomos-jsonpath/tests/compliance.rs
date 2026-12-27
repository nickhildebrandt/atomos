// SPDX-License-Identifier: Apache-2.0

//! The `JSONPath` Compliance Test Suite, every case of it: each query the
//! suite calls invalid is refused, and each valid one selects exactly the
//! nodes the suite names -- their values and their Normalized Paths, in
//! the suite's order or, where the RFC leaves the order of an object's
//! members open, in one of the orders the suite allows. The suite is the
//! working group's own verdict on RFC 9535, not a second implementation.
//!
//! `tests/fixtures/compliance/cts.json` is the suite's `cts.json` at commit
//! 9c3681e0822c4ac3c806c5c9b07c3737bc7d82be of
//! <https://github.com/jsonpath-standard/jsonpath-compliance-test-suite>
//! (SHA-256 9041d15d892e65c6ded600581abed3c2fa988c3987e4dff91db90e5a2eede858
//! as published), under the BSD-2-Clause licence beside it (`LICENSE`,
//! `NOTICE`). It is made ASCII as the repository's §1 requires, without a
//! change to what it holds: every character outside ASCII -- which the
//! file has inside its JSON strings alone -- is written as JSON's `\uXXXX`
//! escape in lower-case hexadecimal, a pair of surrogate escapes above
//! U+FFFF, and nothing else is changed, so that the file reads as the same
//! JSON value. `LICENSE` and `NOTICE` are the suite's, their line ends
//! made line feeds and their trailing blank lines taken off. `SHA256SUMS`
//! beside them pins the three as they are here.

mod common;

use atomos_json::Value;
use atomos_jsonpath::Query;

use common::{pinned, sha256};

/// The suite, as it is vendored.
const SUITE: &str = include_str!("fixtures/compliance/cts.json");

/// How many cases the suite holds at the commit taken.
const CASES: usize = 753;

/// Specification pin: the suite, its licence and its notice are the files
/// pinned, so that a case changed by hand fails here before it passes
/// below.
#[test]
fn the_compliance_suite_is_the_one_pinned() {
    let sums = include_str!("fixtures/compliance/SHA256SUMS");
    let files = [
        ("cts.json", SUITE),
        ("LICENSE", include_str!("fixtures/compliance/LICENSE")),
        ("NOTICE", include_str!("fixtures/compliance/NOTICE")),
    ];
    for (name, text) in files {
        assert_eq!(sha256(text.as_bytes()), pinned(sums, name), "{name}");
    }
    assert!(SUITE.is_ascii(), "the suite is held to ASCII");
}

/// What one case asks.
struct Case<'a> {
    /// Its name.
    name: &'a str,
    /// The query.
    selector: &'a str,
    /// The document, where the query is valid.
    document: Option<&'a Value>,
    /// Each result allowed: its values and its paths.
    results: Vec<(&'a Value, &'a Value)>,
}

/// Every case of the suite.
fn cases(suite: &Value) -> Vec<Case<'_>> {
    let tests = suite
        .get("tests")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("the suite has no tests"));
    tests
        .iter()
        .map(|test| {
            let field = |key: &str| test.get(key);
            let name = field("name").and_then(Value::as_str).unwrap_or_default();
            let selector = field("selector")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{name} has no selector"));
            let results = match (field("result"), field("result_paths")) {
                (Some(values), Some(paths)) => vec![(values, paths)],
                _ => match (
                    field("results").and_then(Value::as_array),
                    field("results_paths").and_then(Value::as_array),
                ) {
                    (Some(values), Some(paths)) => values.iter().zip(paths).collect(),
                    _ => Vec::new(),
                },
            };
            Case {
                name,
                selector,
                document: field("document"),
                results,
            }
        })
        .collect()
}

/// What one case found wrong, or nothing where it holds.
fn fault(case: &Case<'_>) -> Option<String> {
    let read = Query::read(case.selector);
    let Some(document) = case.document else {
        return read.ok().map(|_| {
            format!(
                "{}: {:?} was read, though invalid",
                case.name, case.selector
            )
        });
    };
    let query = match read {
        Ok(query) => query,
        Err(error) => {
            return Some(format!(
                "{}: {:?} was refused: {}",
                case.name,
                case.selector,
                atomos_error::said(&error)
            ));
        }
    };
    let nodes = match query.select(document) {
        Ok(nodes) => nodes,
        Err(error) => {
            return Some(format!("{}: {}", case.name, atomos_error::said(&error)));
        }
    };
    let values: Vec<Value> = nodes.iter().map(|node| node.value.clone()).collect();
    let paths: Vec<Value> = nodes
        .iter()
        .map(|node| Value::String(node.path.to_string()))
        .collect();
    let found = (Value::Array(values), Value::Array(paths));
    if case.results.is_empty() {
        return Some(format!("{}: the case names no result", case.name));
    }
    if case
        .results
        .iter()
        .any(|(values, paths)| found.0 == **values && found.1 == **paths)
    {
        None
    } else {
        Some(format!(
            "{}: {:?} selected {} at {}",
            case.name, case.selector, found.0, found.1
        ))
    }
}

/// Specification test, the `JSONPath` Compliance Test Suite: all 753 cases,
/// none passed over -- invalid queries refused, valid ones selecting
/// exactly the values and the Normalized Paths the suite names.
#[test]
fn every_case_of_the_compliance_test_suite_holds() {
    let suite: Value = atomos_json::from_str(SUITE)
        .unwrap_or_else(|error| panic!("the suite: {}", atomos_error::said(&error)));
    let cases = cases(&suite);
    assert_eq!(cases.len(), CASES);
    let failures: Vec<String> = cases.iter().filter_map(fault).collect();
    assert!(
        failures.is_empty(),
        "{} of {CASES} cases failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
