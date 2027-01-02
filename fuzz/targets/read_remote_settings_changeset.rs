// SPDX-License-Identifier: Apache-2.0

//! Any bytes as `atomos-feeds` reads a changeset of Mozilla's Remote
//! Settings (roadmap M4.270: where Mozilla publishes the revocations of its
//! root program), as a router or Mozilla serves it to every machine.
//! Whatever the bytes hold, the reading ends in a changeset or in a refusal
//! naming its cause, never in a panic; a changeset read is signed over one
//! text -- ASCII, read back by the canonical reader as the object of its
//! collection, its records sorted by their ids and its moment -- and asks
//! each chain once. No chain is at hand, so that every signature is said
//! unfetched and nothing is taken. Its chains are judged by no source,
//! for the one reason of the closed list, a world the test stands up
//! itself: the fuzzer's bytes, whose chains no list names and which never
//! reach a chain's verification here.
//!
//! What is read is its moment, its signatures -- those of another mode
//! passed over, eight at most of the one Firefox verifies --, its records
//! whole, and each attachment's SHA-256 and size; a refusal names its place
//! as well as its cause. The router is a project's.
//!
//! Its seeds are a changeset of each part, one of an attachment, one of
//! another mode, and one refused for each of a tombstone, a fraction and a
//! record named twice.
//!
//! Checksums: none.

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use atomos_cryptography::content_signature::Root;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_feeds::remote_settings::{self, ONECRL, Untaken};
use atomos_json::Value;

/// One run: the input read as a changeset, its signed text read back, and
/// it verified with no chain at hand.
fn exercise(data: &[u8]) {
    let changeset = match remote_settings::read(data) {
        Ok(changeset) => changeset,
        Err(refusal) => {
            let _ = refusal.to_string();
            return;
        }
    };
    let signed = changeset
        .signed(&ONECRL)
        .expect("every changeset read has its signed text");
    assert!(signed.is_ascii(), "the signed text is ASCII");
    let value = atomos_json::canonical::value_of(signed.as_bytes()).expect("the signed text reads");
    let records = value["data"].as_array().expect("the records are a list");
    assert_eq!(records.len(), changeset.records().len());
    let ids: Vec<Vec<u16>> = records
        .iter()
        .map(|record| {
            record["id"]
                .as_str()
                .expect("an id")
                .encode_utf16()
                .collect()
        })
        .collect();
    assert!(
        ids.is_sorted(),
        "the records are signed in their ids' order"
    );
    assert_eq!(
        value["last_modified"],
        Value::String(changeset.timestamp().to_string())
    );
    let chains = changeset.chains();
    assert_eq!(
        chains.iter().collect::<BTreeSet<_>>().len(),
        chains.len(),
        "each chain is asked once"
    );
    let root = Root::mozilla_production().expect("the root carried reads");
    let unfetched = changeset.signatures().len();
    match remote_settings::verify(
        changeset,
        &ONECRL,
        &BTreeMap::new(),
        &root,
        None,
        SystemTime::UNIX_EPOCH,
        &Checked::Not(Unchecked::TestAuthority),
    ) {
        Err(Untaken::Unsigned { tried, .. }) => assert_eq!(tried.0.len(), unfetched),
        Err(Untaken::NoSignature) => assert_eq!(unfetched, 0),
        other => panic!("taken without a chain: {other:?}"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
