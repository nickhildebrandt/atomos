// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TPM-5, REQ-TPM-3. Technique: property. Oracle: relation.
//! What atomos-tpm reads (§7: every parser boundary; decision 0065 as
//! amended 2026-12-23), the first byte choosing:
//!
//! - an even one: the rest as a kept key, through `key::KeyBlob::read`: a
//!   key read is the bytes it reads from when written again;
//! - an odd one: the rest as `.pcrsig`, systemd-measure's JSON, through
//!   `policy::SignedPolicy::read`, for a fixed key: a file read is one
//!   `serde_json`'s `Value`, which reads every value, reads too, and names
//!   under `sha256` an entry for PCR 11 alone by that key whose policy is
//!   the one read. The signature is the TPM's to check, not the reader's.
//!
//! A kept key comes from its caller; `.pcrsig` from the ESP, which whoever
//! holds the disk writes.

use atomos_tpm::key::KeyBlob;
use atomos_tpm::policy::{PolicyKey, SignedPolicy};

/// The PCR-policy key the signatures are read for: the crate's fixture.
const KEY: &[u8] =
    include_bytes!("../../crates/atomos-tpm/tests/fixtures/policy-key/policy-key-one.pem");

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        if let Ok(blob) = KeyBlob::read(rest) {
            assert_eq!(blob.to_bytes(), rest, "a kept key written again differs");
        }
    } else {
        let key = PolicyKey::read(KEY).expect("the fixture is a key");
        if let Ok(signed) = SignedPolicy::read(rest, &key, None) {
            assert!(
                named(rest, &key.fingerprint(), &signed.approved),
                "a policy read that the JSON does not hold for PCR 11 and the key"
            );
        }
    }
}

/// Whether `json`, read on its own as any JSON, holds under `sha256` an
/// entry for PCR 11 alone by the key `fingerprint` whose policy is
/// `approved`: the second reading the first is held to.
fn named(json: &[u8], fingerprint: &[u8; 32], approved: &[u8; 32]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(json) else {
        return false;
    };
    let Some(entries) = value.get("sha256").and_then(serde_json::Value::as_array) else {
        return false;
    };
    entries.iter().any(|entry| {
        entry.get("pcrs") == Some(&serde_json::json!([11]))
            && entry
                .get("pkfp")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|text| text.eq_ignore_ascii_case(&hex::encode(fingerprint)))
            && entry
                .get("pol")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|text| text.eq_ignore_ascii_case(&hex::encode(approved)))
    })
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
        eprintln!("read_tpm_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
