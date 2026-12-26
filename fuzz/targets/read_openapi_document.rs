// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-API-2, REQ-API-3. Technique: syntax. Oracle: relation.
//!
//! An API's description, an OpenAPI 3.2 document in JSON, as the atomos API
//! Standard's lint reads every one in the workspace and the standard's diff
//! and builders will (Q-355; section 7: every parser boundary): read or
//! refused, never a panic; a JSON value read written again as compact text
//! and read back as itself; a document refused names at least one member,
//! each by a rule of the standard; a document read is of the profile's
//! version.

use atomos_openapi::{Error, VERSIONS, json};

/// One run: the input read as JSON, then as a document of the profile.
fn exercise(data: &[u8]) {
    if let Ok(value) = json::read(data) {
        let written = value.to_string();
        assert_eq!(
            json::read(written.as_bytes()).as_ref(),
            Ok(&value),
            "a value written out reads back as itself"
        );
    }
    match atomos_openapi::read(data) {
        Ok(document) => assert!(document.openapi.starts_with(VERSIONS)),
        Err(Error::Refused(refusals)) => {
            assert!(!refusals.is_empty(), "a refusal names what it refuses");
            for refusal in &refusals {
                assert!(refusal.rule.starts_with("API-"), "{}", refusal.rule);
            }
        }
        Err(Error::Malformed(malformed)) => {
            assert!(json::read(data).is_err());
            assert!(malformed.line >= 1);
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
        eprintln!("read_openapi_document: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
