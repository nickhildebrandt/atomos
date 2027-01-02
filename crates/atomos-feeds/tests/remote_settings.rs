// SPDX-License-Identifier: Apache-2.0

//! Mozilla's Remote Settings changesets read and taken as Firefox takes
//! them, held to changesets Mozilla served and to a breaker of every rule.
//!
//! The oracle is Mozilla itself: two changesets of its root program's
//! collections as `firefox.settings.services.mozilla.com` answered them on
//! 2026-12-28 at 08:41:55 UTC (`/v1/buckets/security-state/collections/
//! <name>/changeset?_expected=0`), the chains their signatures' `x5u`
//! served, and one attachment of CRLite's as Mozilla's attachments' server
//! served it, all in `tests/fixtures/remote-settings/` -- each signature
//! checked with Python's `cryptography` over the text Firefox signs before
//! it was kept. OneCRL's changeset held one letter beyond ASCII, U+00F3,
//! which is kept as JSON's escape of it, `\u00f3`, the same JSON text (the
//! repository's text is ASCII, CONTRIBUTING §1): its served bytes' SHA-256
//! is `c0bb4bf769ad88e815d04304631e96644e888291e2d6be9ddccb4c3a187e3afe`.
//! The text those signatures are taken over, Firefox's canonical form of a
//! changeset's records, is held to the cases of Firefox's own test of
//! `CanonicalJSON` (MPL-2.0; the last test, which says whence they come).

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use atomos_cryptography::content_signature::{Root, Unverified};
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_feeds::remote_settings::{
    self, CERT_REVOCATIONS, Changeset, Collection, HEAVIEST, ONECRL, SIGNATURES, SKEW, Unmatched,
    Unread, Untaken, Why,
};
use atomos_json::{Value, json};
use proptest::prelude::{Strategy, any, prop, proptest};

/// The moment the changesets were fetched: 2026-12-28 08:41:55 UTC.
const FETCHED: u64 = 1_798_447_315;

/// `name` of the fixtures, held to its SHA-256 as it was kept.
fn fixture(name: &str, pin: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/remote-settings/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).expect("the fixture is there");
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
        pin,
        "{path} is not the file kept"
    );
    bytes
}

/// OneCRL's changeset, its timestamp and its chain's URL and bytes.
fn onecrl() -> (Vec<u8>, String, Vec<u8>) {
    (
        fixture(
            "onecrl.json",
            "a7c4d0985f2ec5d2c4ab19d0b57611dfbe71d8d0641be0928770cbb75b86fefe",
        ),
        "https://content-signature-2.cdn.mozilla.net/g/chains/202402/onecrl.content-signature.\
         mozilla.org-2027-01-25-00-28-44.chain"
            .to_owned(),
        fixture(
            "onecrl-2027-01-25.chain",
            "3c7762ee365e050f1655e170cf72ba3ccc53ecd1bbf4aa29da23b51c706044ca",
        ),
    )
}

/// CRLite's changeset, and its chain's URL and bytes.
fn revocations() -> (Vec<u8>, String, Vec<u8>) {
    (
        fixture(
            "cert-revocations.json",
            "f9848ec8cba24ae2f04b8d97bb6ca276244da5912c2ac4b3a1fef93518d08f98",
        ),
        "https://content-signature-2.cdn.mozilla.net/g/chains/202402/onecrl.content-signature.\
         mozilla.org-2027-02-14-01-15-27.chain"
            .to_owned(),
        fixture(
            "onecrl-2027-02-14.chain",
            "7065d34d472e0291eea1e6dc399ae07e9ad4bfb4cc030a4ecfe3eca84f6194e7",
        ),
    )
}

/// The moment `seconds` since 1970.
fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The chain `bytes` by its URL.
fn chains(x5u: &str, bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([(x5u.to_owned(), bytes.to_vec())])
}

/// `changeset` read and verified as `collection`'s at [`FETCHED`], nothing
/// held.
fn taken(
    changeset: &[u8],
    collection: &Collection,
    x5u: &str,
    chain: &[u8],
) -> Result<remote_settings::Verified, Untaken> {
    let read = remote_settings::read(changeset).expect("a changeset");
    let root = Root::mozilla_production().expect("the root");
    remote_settings::verify(
        read,
        collection,
        &chains(x5u, chain),
        &root,
        None,
        at(FETCHED),
        &Checked::Not(Unchecked::TestAuthority),
    )
}

/// `changeset` as a JSON value, changed by `change`, written again.
fn changed(changeset: &[u8], change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value: Value = atomos_json::from_slice(changeset).expect("JSON");
    change(&mut value);
    atomos_json::to_vec(&value).expect("written")
}

/// Verifies: REQ-SIGN-223. Technique: differential, scenario. Oracle: reference.
/// The changesets Mozilla served are taken: their signature over the text
/// Firefox signs verifies with the chain Mozilla served, to Firefox's root.
#[test]
fn the_changesets_mozilla_served_are_taken() {
    let (changeset, x5u, chain) = onecrl();
    let verified = taken(&changeset, &ONECRL, &x5u, &chain).expect("Mozilla's");
    assert_eq!(verified.changeset().timestamp(), 1_797_874_801_745);
    // The chain the signature verified with, the one worth keeping.
    assert_eq!(verified.x5u(), x5u);
    assert_eq!(verified.changeset().records().len(), 947);
    let (changeset, x5u, chain) = revocations();
    let verified = taken(&changeset, &CERT_REVOCATIONS, &x5u, &chain).expect("Mozilla's");
    assert_eq!(verified.changeset().timestamp(), 1_798_426_622_064);
    assert_eq!(verified.changeset().records().len(), 106);
    let first = &verified.changeset().records()[0];
    assert_eq!(first.id(), "b2861553-486d-4100-a648-a77594208e2a");
    assert_eq!(first.last_modified(), 1_798_426_622_064);
    assert_eq!(
        first.members().get("channel").and_then(Value::as_str),
        Some("compat")
    );
}

/// Verifies: REQ-SIGN-223. Technique: partition. Oracle: specification.
/// The signed text names the collection, sorts the records by their ids,
/// writes the moment as a string, and escapes what is not ASCII as Firefox
/// does.
#[test]
fn the_signed_text_is_firefox_s() {
    let (changeset, _, _) = onecrl();
    let read = remote_settings::read(&changeset).expect("a changeset");
    let signed = read.signed(&ONECRL).expect("written");
    assert!(signed.starts_with("{\"collection\":\"security-state/onecrl\",\"data\":[{"));
    assert!(signed.ends_with("}],\"last_modified\":\"1797874801745\"}"));
    assert!(signed.contains("AC Representaci\\u00f3n certificate"));
    assert!(signed.is_ascii());
    let ids: Vec<&str> = read
        .records()
        .iter()
        .map(remote_settings::Record::id)
        .collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    let positions: Vec<usize> = sorted
        .iter()
        .map(|id| {
            signed
                .find(&format!("\"id\":\"{id}\""))
                .expect("each id is signed")
        })
        .collect();
    assert!(
        positions.is_sorted(),
        "the records are signed in their ids' order"
    );
    assert_ne!(ids, sorted, "the changeset holds them in another order");
}

/// Verifies: REQ-SIGN-223. Technique: partition. Oracle: specification.
/// A record changed, a record added or taken away, another moment, another
/// collection, or the signature of the older form alone, which names no
/// collection: no signature is Mozilla's.
#[test]
fn a_changeset_changed_or_of_another_collection_is_not_signed() {
    let (changeset, x5u, chain) = onecrl();
    let breakers: [(&str, Vec<u8>); 5] = [
        (
            "a record changed",
            changed(&changeset, |value| {
                value["changes"][0]["enabled"] = json!(true);
            }),
        ),
        (
            "a record added",
            changed(&changeset, |value| {
                if let Some(changes) = value["changes"].as_array_mut() {
                    changes.push(json!({"id": "0", "last_modified": 1}));
                }
            }),
        ),
        (
            "a record taken away",
            changed(&changeset, |value| {
                if let Some(changes) = value["changes"].as_array_mut() {
                    changes.pop();
                }
            }),
        ),
        (
            "another moment",
            changed(&changeset, |value| {
                value["timestamp"] = json!(1_797_874_801_746_u64);
            }),
        ),
        (
            "the older form's signature alone",
            changed(&changeset, |value| {
                if let Some(signatures) = value["metadata"]["signatures"].as_array_mut() {
                    signatures.truncate(1);
                }
            }),
        ),
    ];
    for (breaker, changeset) in breakers {
        let refused = taken(&changeset, &ONECRL, &x5u, &chain);
        assert!(
            matches!(&refused, Err(Untaken::Unsigned { tried, .. })
                if tried.0.iter().all(|(_, why)| matches!(why, Why::Unverified(Unverified::Signature)))),
            "{breaker}: {refused:?}"
        );
    }
    let refused = taken(&changeset, &CERT_REVOCATIONS, &x5u, &chain);
    assert!(
        matches!(&refused, Err(Untaken::Unsigned { collection, .. }) if collection == "security-state/cert-revocations")
    );
}

/// Verifies: REQ-SIGN-223. Technique: partition. Oracle: specification.
/// A chain not at hand, another signer's chain, and one judged after it
/// ended, each said for each signature.
#[test]
fn a_signature_without_its_chain_or_with_another_is_not_taken() {
    let (changeset, x5u, chain) = onecrl();
    let (_, other_x5u, other_chain) = revocations();
    let root = Root::mozilla_production().expect("the root");
    let read = || remote_settings::read(&changeset).expect("a changeset");
    let refused = remote_settings::verify(
        read(),
        &ONECRL,
        &BTreeMap::new(),
        &root,
        None,
        at(FETCHED),
        &Checked::Not(Unchecked::TestAuthority),
    );
    assert!(matches!(&refused, Err(Untaken::Unsigned { tried, .. })
        if tried.0.len() == 2 && tried.0.iter().all(|(said, why)| *said == x5u && matches!(why, Why::NoChain))));
    let refused = remote_settings::verify(
        read(),
        &ONECRL,
        &chains(&x5u, &other_chain),
        &root,
        None,
        at(FETCHED),
        &Checked::Not(Unchecked::TestAuthority),
    );
    assert!(matches!(&refused, Err(Untaken::Unsigned { tried, .. })
        if tried.0.iter().all(|(_, why)| matches!(why, Why::Unverified(Unverified::Signature)))));
    // Judged after the signer's certificate ended (2027-01-25).
    let after = at(1_801_000_000);
    let refused = remote_settings::verify(
        read(),
        &ONECRL,
        &chains(&x5u, &chain),
        &root,
        None,
        after,
        &Checked::Not(Unchecked::TestAuthority),
    );
    assert!(matches!(&refused, Err(Untaken::Unsigned { tried, .. })
        if tried.0.iter().all(|(_, why)| matches!(why, Why::Unverified(Unverified::Untrusted(_))))));
    assert_ne!(x5u, other_x5u);
    assert_eq!(read().chains(), [x5u.as_str()]);
    let said = refused.expect_err("refused").to_string();
    assert!(
        said.starts_with(&format!(
            "no signature of the changeset is Mozilla's over the security-state/onecrl collection: {x5u}: \
             the signer's chain does not verify to the root it must end at: certificate has expired"
        )),
        "{said}"
    );
    let unfetched = remote_settings::verify(
        read(),
        &ONECRL,
        &BTreeMap::new(),
        &root,
        None,
        at(FETCHED),
        &Checked::Not(Unchecked::TestAuthority),
    )
    .expect_err("refused")
    .to_string();
    assert_eq!(
        unfetched,
        format!(
            "no signature of the changeset is Mozilla's over the security-state/onecrl collection: \
             {x5u}: its chain is not at hand; {x5u}: its chain is not at hand"
        )
    );
}

/// Verifies: REQ-SIGN-223. Technique: boundary, state-transition. Oracle: specification.
/// A changeset older than the one held is refused, one of the same moment
/// or newer taken; and one dated more than an hour past this machine's
/// clock is refused, one an hour past taken.
#[test]
fn an_older_changeset_or_one_of_the_future_is_not_taken() {
    let (changeset, x5u, chain) = revocations();
    let root = Root::mozilla_production().expect("the root");
    let moment = 1_798_426_622_064_u64;
    let verify = |held: Option<u64>, now: SystemTime| {
        remote_settings::verify(
            remote_settings::read(&changeset).expect("a changeset"),
            &CERT_REVOCATIONS,
            &chains(&x5u, &chain),
            &root,
            held,
            now,
            &Checked::Not(Unchecked::TestAuthority),
        )
    };
    for held in [None, Some(moment), Some(moment - 1), Some(0)] {
        assert!(verify(held, at(FETCHED)).is_ok(), "{held:?}");
    }
    let refused = verify(Some(moment + 1), at(FETCHED));
    assert!(
        matches!(refused, Err(Untaken::Older { moment: said, held }) if said == moment && held == moment + 1)
    );
    let edge = SystemTime::UNIX_EPOCH + Duration::from_millis(moment) - SKEW;
    assert!(verify(None, edge).is_ok());
    let before = edge - Duration::from_millis(1);
    let refused = verify(None, before);
    assert!(
        matches!(refused, Err(Untaken::Future { moment: said, now }) if said == moment && now == moment - 3_600_001)
    );
    assert_eq!(
        verify(None, before).expect_err("of the future").to_string(),
        "the changeset is of 1798426622064 ms since 1970, more than an hour past this machine's \
         clock at 1798423022063: a moment yet to come dates nothing (decision 0147), so this \
         machine's clock or Mozilla's is wrong"
    );
    assert_eq!(
        verify(Some(moment + 1), at(FETCHED))
            .expect_err("older")
            .to_string(),
        "the changeset is of 1798426622064 ms since 1970, older than the 1798426622065 of the \
         changeset held: a copy served late or replayed, which would take back what Mozilla \
         published"
    );
}

/// Verifies: REQ-SIGN-223. Technique: partition, boundary. Oracle: reference.
/// The attachment Mozilla served is the one its signed record names; a byte
/// changed, a byte cut, another record and a record without one are not.
#[test]
fn an_attachment_is_taken_by_its_signed_sha256_and_size() {
    let (changeset, x5u, chain) = revocations();
    let verified = taken(&changeset, &CERT_REVOCATIONS, &x5u, &chain).expect("Mozilla's");
    let id = "7e3c0574-7c8b-441b-8a25-164740ce5ceb";
    let bytes = fixture(
        &format!("{id}.delta"),
        "21e4b01d4fc682ad98ba13124fc0824f1951e5447d4283f3b54ad83cf64f69df",
    );
    let record = verified.attachment(id, &bytes).expect("the file named");
    let attachment = record.attachment().expect("named");
    assert_eq!(attachment.size, 110_426);
    assert!(
        attachment
            .location
            .ends_with("15127fcd-fb35-43aa-a761-8ca19315df66.delta")
    );
    let mut flipped = bytes.clone();
    flipped[55_000] ^= 1;
    assert_eq!(
        verified.attachment(id, &flipped),
        Err(Unmatched::Digest { id: id.to_owned() })
    );
    assert_eq!(
        verified.attachment(id, &bytes[..bytes.len() - 1]),
        Err(Unmatched::Size {
            id: id.to_owned(),
            named: 110_426,
            found: 110_425
        })
    );
    assert_eq!(
        verified.attachment("no such record", &bytes),
        Err(Unmatched::NoRecord {
            id: "no such record".to_owned()
        })
    );
    let (changeset, x5u, chain) = onecrl();
    let verified = taken(&changeset, &ONECRL, &x5u, &chain).expect("Mozilla's");
    let first = verified.changeset().records()[0].id().to_owned();
    assert_eq!(
        verified.attachment(&first, &bytes),
        Err(Unmatched::NoAttachment { id: first.clone() })
    );
    for (refused, said) in [
        (
            Unmatched::Digest { id: "a".to_owned() },
            "the attachment of the record \"a\" is not the file its record names: its SHA-256 differs",
        ),
        (
            Unmatched::Size {
                id: "a".to_owned(),
                named: 2,
                found: 1,
            },
            "the attachment of the record \"a\" is 1 bytes, not the 2 its record names",
        ),
        (
            Unmatched::NoRecord { id: "a".to_owned() },
            "the changeset holds no record of the id \"a\"",
        ),
        (
            Unmatched::NoAttachment { id: "a".to_owned() },
            "the record \"a\" names no attachment",
        ),
    ] {
        assert_eq!(refused.to_string(), said);
    }
}

/// A changeset of `records`, with one signature, at the moment 7.
fn written(records: &Value) -> Vec<u8> {
    atomos_json::to_vec(&json!({
        "timestamp": 7,
        "metadata": {"signatures": [{"x5u": "https://a.test/chain", "signature": "AAAA", "mode": "p384ecdsa"}]},
        "changes": records,
    }))
    .expect("written")
}

/// Verifies: REQ-SIGN-223. Technique: partition, boundary, syntax. Oracle: specification.
/// What is no changeset is refused, each by its cause and its place.
#[test]
fn what_is_no_changeset_is_refused_at_its_place() {
    let member = |bytes: &[u8]| match remote_settings::read(bytes) {
        Err(Unread::Member { pointer, what }) => (pointer, what),
        other => panic!("not refused for a member: {other:?}"),
    };
    let signatures = |entries: Value| {
        atomos_json::to_vec(
            &json!({"timestamp": 1, "metadata": {"signatures": entries}, "changes": []}),
        )
        .expect("written")
    };
    let cases: [(Vec<u8>, &str, &str); 19] = [
        (b"[]".to_vec(), "top-level value", "an object"),
        (b"{}".to_vec(), "/timestamp", "an integer of nought or more"),
        (b"{\"timestamp\":-1}".to_vec(), "/timestamp", "an integer of nought or more"),
        (b"{\"timestamp\":1}".to_vec(), "/metadata", "an object"),
        (b"{\"timestamp\":1,\"metadata\":{}}".to_vec(), "/metadata/signatures", "a list of one item at least"),
        (signatures(json!([])), "/metadata/signatures", "a list of one item at least"),
        (signatures(json!([1])), "/metadata/signatures/0", "an object"),
        (signatures(json!([{"mode": 1}])), "/metadata/signatures/0/mode", "a string"),
        (signatures(json!([{"signature": "A"}])), "/metadata/signatures/0/x5u", "a string"),
        (signatures(json!([{"x5u": "u"}])), "/metadata/signatures/0/signature", "a string"),
        (
            atomos_json::to_vec(&json!({"timestamp": 1, "metadata": {"signatures": [{"x5u": "u", "signature": "s"}]}}))
                .expect("written"),
            "/changes",
            "a list",
        ),
        (written(&json!([1])), "/changes/0", "an object"),
        (written(&json!([{"id": "a", "last_modified": 1, "deleted": 0}])), "/changes/0/deleted", "a boolean"),
        (written(&json!([{"last_modified": 1}])), "/changes/0/id", "a string"),
        (written(&json!([{"id": "a"}])), "/changes/0/last_modified", "an integer of nought or more"),
        (
            written(&json!([{"id": "a", "last_modified": 1, "attachment": {"hash": "00", "size": 1}}])),
            "/changes/0/attachment/location",
            "a string",
        ),
        (
            written(&json!([{"id": "a", "last_modified": 1, "attachment": {"location": "l", "hash": "AB".repeat(32), "size": 1}}])),
            "/changes/0/attachment/hash",
            "a SHA-256 in lowercase hexadecimal",
        ),
        (
            written(&json!([{"id": "a", "last_modified": 1, "attachment": {"location": "l", "hash": "ab".repeat(31), "size": 1}}])),
            "/changes/0/attachment/hash",
            "a SHA-256 in lowercase hexadecimal",
        ),
        (
            written(&json!([{"id": "a", "last_modified": 1, "attachment": {"location": "l", "hash": "ab".repeat(32)}}])),
            "/changes/0/attachment/size",
            "an integer of nought or more",
        ),
    ];
    for (bytes, pointer, what) in cases {
        assert_eq!(
            member(&bytes),
            (pointer.to_owned(), what),
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let refused = remote_settings::read(&written(
        &json!([{"id": "a", "last_modified": 1, "attachment": 1}]),
    ));
    assert!(
        matches!(refused, Err(Unread::Member { pointer, what: "an object" }) if pointer == "/changes/0/attachment")
    );
    assert_eq!(
        remote_settings::read(b"{\"timestamp\":1,\"metadata\":{}}")
            .expect_err("no signatures")
            .to_string(),
        "the changeset's /metadata/signatures is not a list of one item at least"
    );
}

/// Verifies: REQ-SIGN-223. Technique: partition, boundary. Oracle: specification.
/// A changeset too heavy, no JSON, a number the signed text cannot hold, a
/// tombstone and two records of one id are refused, each for its cause.
#[test]
fn a_changeset_of_values_it_cannot_sign_is_refused_for_its_cause() {
    let heavy = vec![b' '; HEAVIEST + 1];
    assert!(
        matches!(remote_settings::read(&heavy), Err(Unread::Heavy { size }) if size == HEAVIEST + 1)
    );
    assert!(matches!(
        remote_settings::read(&heavy[..HEAVIEST]),
        Err(Unread::Json(_))
    ));
    assert!(matches!(
        remote_settings::read(b"{\"timestamp\":"),
        Err(Unread::Json(_))
    ));
    let fraction = br#"{"timestamp":1,"metadata":{"signatures":[{"x5u":"u","signature":"s"}]},"changes":[{"id":"a","last_modified":1,"weight":0.5}]}"#;
    let refused = remote_settings::read(fraction).expect_err("a fraction");
    assert!(matches!(
        &refused,
        Unread::Json(atomos_json::canonical::Error::Fraction { .. })
    ));
    assert_eq!(
        refused.to_string(),
        "the changeset is no JSON of exact values"
    );
    let deleted = remote_settings::read(&written(&json!([
        {"id": "a", "last_modified": 1, "deleted": false},
        {"id": "b", "last_modified": 1, "deleted": true}
    ])));
    assert!(matches!(&deleted, Err(Unread::Deleted { pointer }) if pointer == "/changes/1"));
    assert_eq!(
        deleted.expect_err("a tombstone").to_string(),
        "the changeset's record /changes/1 is deleted: a changeset read whole holds no tombstone"
    );
    let twice = remote_settings::read(&written(&json!([
        {"id": "a", "last_modified": 1},
        {"id": "b", "last_modified": 1},
        {"id": "a", "last_modified": 2}
    ])));
    assert!(
        matches!(&twice, Err(Unread::Twice { id, pointer }) if id == "a" && pointer == "/changes/2")
    );
    assert_eq!(
        twice.expect_err("twice").to_string(),
        "the changeset holds two records of the id \"a\", the second at /changes/2"
    );
    assert_eq!(
        Unread::Heavy { size: 3 }.to_string(),
        format!("the changeset is 3 bytes, more than the {HEAVIEST} a changeset may be")
    );
}

/// Verifies: REQ-SIGN-223. Technique: boundary. Oracle: specification.
/// A changeset names [`SIGNATURES`] signatures of the mode Firefox verifies
/// at most, those of another mode not counted: one more is refused before
/// any chain is asked.
#[test]
fn a_changeset_of_more_signatures_than_its_bound_is_refused() {
    let named = |count: usize, other: usize| {
        let mut entries: Vec<Value> = (0..count)
            .map(|index| json!({"x5u": format!("https://a.test/{index}"), "signature": "A", "mode": "p384ecdsa"}))
            .collect();
        entries.extend((0..other).map(|_| json!({"mode": "mldsa87"})));
        remote_settings::read(
            &atomos_json::to_vec(
                &json!({"timestamp": 1, "metadata": {"signatures": entries}, "changes": []}),
            )
            .expect("written"),
        )
    };
    assert_eq!(SIGNATURES, 8);
    let read = named(SIGNATURES, 3).expect("a changeset");
    assert_eq!(read.signatures().len(), SIGNATURES);
    assert_eq!(read.chains().len(), SIGNATURES);
    let refused = named(SIGNATURES + 1, 0);
    assert!(
        matches!(&refused, Err(Unread::Signatures { count }) if *count == SIGNATURES + 1),
        "{refused:?}"
    );
    assert_eq!(
        refused.expect_err("too many").to_string(),
        "the changeset names 9 signatures of the mode p384ecdsa, more than the 8 a changeset may \
         name"
    );
}

/// Verifies: REQ-SIGN-223. Technique: state-transition. Oracle: specification.
/// The changesets held follow one another: the first taken with nothing
/// held, the same served again taken by the moment it left, and once a newer
/// one is held it is refused as older -- each verdict by the moment the one
/// before left.
#[test]
fn each_changeset_taken_is_held_against_the_next() {
    let (changeset, x5u, chain) = onecrl();
    let root = Root::mozilla_production().expect("the root");
    let verify = |held: Option<u64>| {
        remote_settings::verify(
            remote_settings::read(&changeset).expect("a changeset"),
            &ONECRL,
            &chains(&x5u, &chain),
            &root,
            held,
            at(FETCHED),
            &Checked::Not(Unchecked::TestAuthority),
        )
    };
    let first = verify(None).expect("taken with nothing held");
    let held = first.changeset().timestamp();
    let again = verify(Some(held)).expect("the same served again");
    assert_eq!(again, first);
    let newer = held + 1;
    assert!(matches!(
        verify(Some(newer)),
        Err(Untaken::Older { moment, held: said }) if moment == held && said == newer
    ));
}

/// Verifies: REQ-SIGN-223. Technique: boundary. Oracle: specification.
/// A clock before 1970 is read as 1970, at which no chain of Mozilla's is
/// valid: nothing is taken.
#[test]
fn a_clock_before_1970_takes_nothing() {
    let (changeset, x5u, chain) = onecrl();
    let root = Root::mozilla_production().expect("the root");
    let refused = remote_settings::verify(
        remote_settings::read(&changeset).expect("a changeset"),
        &ONECRL,
        &chains(&x5u, &chain),
        &root,
        None,
        SystemTime::UNIX_EPOCH - SKEW,
        &Checked::Not(Unchecked::TestAuthority),
    );
    assert!(
        matches!(&refused, Err(Untaken::Unsigned { tried, .. })
            if !tried.0.is_empty()
                && tried.0.iter().all(|(_, why)| matches!(why, Why::Unverified(Unverified::Untrusted(_))))),
        "{refused:?}"
    );
}

/// Verifies: REQ-SIGN-223. Technique: partition. Oracle: specification.
/// A signature of another mode is passed over, as Firefox passes it over,
/// whatever it holds; a changeset of no other is refused before any
/// signature is tried; and the chains are asked each once.
#[test]
fn a_signature_of_another_mode_is_passed_over() {
    let bytes = atomos_json::to_vec(&json!({
        "timestamp": 1,
        "metadata": {"signatures": [
            {"mode": "mldsa87"},
            {"x5u": "https://a.test/1", "signature": "A"},
            {"x5u": "https://a.test/2", "signature": "B", "mode": "p384ecdsa"},
            {"x5u": "https://a.test/1", "signature": "C"}
        ]},
        "changes": []
    }))
    .expect("written");
    let read = remote_settings::read(&bytes).expect("a changeset");
    assert_eq!(read.signatures().len(), 3);
    assert_eq!(read.signatures()[0].signature, "A");
    assert_eq!(read.chains(), ["https://a.test/1", "https://a.test/2"]);
    let other = atomos_json::to_vec(&json!({
        "timestamp": 1,
        "metadata": {"signatures": [{"mode": "mldsa87", "x5u": "u", "signature": "s"}]},
        "changes": []
    }))
    .expect("written");
    let read = remote_settings::read(&other).expect("a changeset");
    let root = Root::mozilla_production().expect("the root");
    let refused = remote_settings::verify(
        read,
        &ONECRL,
        &BTreeMap::new(),
        &root,
        None,
        at(FETCHED),
        &Checked::Not(Unchecked::TestAuthority),
    );
    assert!(matches!(refused, Err(Untaken::NoSignature)));
    assert_eq!(
        Untaken::NoSignature.to_string(),
        "the changeset holds no signature of the mode p384ecdsa, the one Firefox verifies"
    );
}

/// Records of a few members each, of distinct ids.
fn records() -> impl Strategy<Value = Vec<Value>> {
    prop::collection::btree_map("[a-z0-9\\x{e9}\\x{1f600}-]{1,12}", (0..1_000_000_u64, any::<bool>()), 0..12).prop_map(
        |records| {
            records
                .into_iter()
                .map(|(id, (moment, enabled))| json!({"id": id, "last_modified": moment, "enabled": enabled}))
                .collect()
        },
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SIGN-223. Technique: property, metamorphic. Oracle: relation.
    /// The signed text does not depend on the order the changeset holds its
    /// records in, nor on the form its JSON is written in.
    #[test]
    fn the_signed_text_is_one_whatever_the_records_order_or_the_text_s_form(
        records in records(),
        rotation in 0..12_usize,
    ) {
        let mut rotated = records.clone();
        if !rotated.is_empty() {
            let by = rotation % rotated.len();
            rotated.rotate_left(by);
        }
        let first = remote_settings::read(&written(&Value::Array(records))).expect("a changeset");
        let pretty = atomos_json::to_vec_pretty(&json!({
            "changes": Value::Array(rotated),
            "metadata": {"signatures": [{"signature": "AAAA", "x5u": "https://a.test/chain", "mode": "p384ecdsa"}]},
            "timestamp": 7,
        }))
        .expect("written");
        let second = remote_settings::read(&pretty).expect("a changeset");
        let signed = first.signed(&ONECRL).expect("written");
        proptest::prop_assert_eq!(&signed, &second.signed(&ONECRL).expect("written"));
        proptest::prop_assert!(signed.is_ascii());
    }

    /// Verifies: REQ-SIGN-223. Technique: property. Oracle: relation.
    /// Any bytes are read as a changeset or refused, never more.
    #[test]
    fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(read) = remote_settings::read(&bytes) {
            proptest::prop_assert!(read.signed(&ONECRL).expect("written").is_ascii());
        }
    }
}

/// Verifies: REQ-SIGN-223. Technique: differential. Oracle: reference.
/// The changesets read keep each record whole, its members as Mozilla
/// wrote them.
#[test]
fn a_record_is_kept_whole() {
    let (changeset, _, _) = revocations();
    let read: Changeset = remote_settings::read(&changeset).expect("a changeset");
    let original: Value = atomos_json::from_slice(&changeset).expect("JSON");
    for (index, record) in read.records().iter().enumerate() {
        assert_eq!(
            Some(&Value::Object(record.members().clone())),
            original["changes"].get(index)
        );
    }
}

/// Verifies: REQ-SIGN-223. Technique: partition, differential. Oracle: reference.
/// The text a changeset's signature is checked over is Firefox's canonical
/// form of its records ([`atomos_json::canonical::to_ascii_string`]): each
/// case of Firefox's own test of `CanonicalJSON` whose values are the
/// form's is written as the test asserts
/// (`toolkit/modules/tests/xpcshell/test_CanonicalJSON.js`, mozilla-central
/// 652e50498933 of 2026-12-27, MPL-2.0: each case's input and the output
/// asserted there, written below; moved here from atomos-json's tests on
/// 2026-12-31, by the coordinator's ruling, to the crate whose signatures
/// are taken over the form).
#[test]
fn firefox_s_cases_are_written_as_its_test_asserts() {
    let cases = [
        (json!(["one", "two", "three"]), r#"["one","two","three"]"#),
        (
            json!([{"b": ["two", "three"], "a": ["zero", "one"]}]),
            r#"[{"a":["zero","one"],"b":["two","three"]}]"#,
        ),
        (
            json!([{"b": {"d": "d", "c": "c"}, "a": {"b": "b", "a": "a"}}]),
            r#"[{"a":{"a":"a","b":"b"},"b":{"c":"c","d":"d"}}]"#,
        ),
        (json!([{"key": "\u{2713}"}]), r#"[{"key":"\u2713"}]"#),
        (json!([{"key": "\u{e9}"}]), r#"[{"key":"\u00e9"}]"#),
        (json!([{"\u{e9}": "check"}]), r#"[{"\u00e9":"check"}]"#),
        (
            json!([
                {"foo": "bar", "last_modified": "12345", "id": "1"},
                {"bar": "baz", "last_modified": "45678", "id": "2"}
            ]),
            r#"[{"foo":"bar","id":"1","last_modified":"12345"},{"bar":"baz","id":"2","last_modified":"45678"}]"#,
        ),
        (json!({}), "{}"),
        (json!([]), "[]"),
        (json!(""), r#""""#),
        (json!("This\\and this"), r#""This\\and this""#),
        (json!(0), "0"),
        (
            json!([{
                "a": {
                    "b": "b",
                    "a": "a",
                    "c": {
                        "b": "b",
                        "a": "a",
                        "c": ["b", "a", "c"],
                        "d": {"b": "b", "a": "a"},
                        "id": "1",
                        "e": 1,
                        "f": [2, 3, 1],
                        "g": {"2": 2, "3": 3, "1": {"b": "b", "a": "a", "c": "c"}}
                    }
                },
                "id": "1"
            }]),
            concat!(
                r#"[{"a":{"a":"a","b":"b","c":{"a":"a","b":"b","c":["b","a","c"],"#,
                r#""d":{"a":"a","b":"b"},"e":1,"f":[2,3,1],"g":{"#,
                r#""1":{"a":"a","b":"b","c":"c"},"2":2,"3":3},"id":"1"}},"id":"1"}]"#
            ),
        ),
    ];
    for (value, text) in cases {
        assert_eq!(
            atomos_json::canonical::to_ascii_string(&value).expect("canonical"),
            text,
            "{value}"
        );
    }
}
