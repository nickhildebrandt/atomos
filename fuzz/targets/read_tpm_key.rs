// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TPM-5, REQ-TPM-3. Technique: property. Oracle: relation.
//! What atomos-tpm reads (§7: every parser boundary; decision 0065 as
//! amended 2026-12-23), the first byte choosing:
//!
//! - an even one: the rest as a kept key, through `key::KeyBlob::read`: a
//!   key read is the bytes it reads from when written again; and its two
//!   halves held to what they say, as `atomos_cryptography::tpm` holds them
//!   before the TPM is asked to load them (`KeyPair::checked`) -- the
//!   public area through atomos's own binding, libtss2-mu's
//!   `Tss2_MU_TPM2B_PUBLIC_Unmarshal` (decision 0422; M3.309);
//! - an odd one: the rest as `.pcrsig`, systemd-measure's JSON, through
//!   `policy::SignedPolicy::read`, for a fixed key: a file read is one
//!   `atomos-json`'s `Value`, which reads every value, reads too, and names
//!   under `sha256` an entry for PCR 11 alone by that key whose policy is
//!   the one read. The signature is the TPM's to check, not the reader's.
//!
//! A kept key comes from its caller; `.pcrsig` from the ESP, which whoever
//! holds the disk writes.
//!
//! Checksums: none: a kept key's private part carries the integrity HMAC
//! of TPM 2.0, which only the TPM checks, when it loads the key.

use atomos_cryptography::tpm::KeyPair;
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
            let (public, wrapped) = public_half(rest);
            let pair = KeyPair {
                public: public.to_vec(),
                wrapped: wrapped.to_vec(),
            };
            // Whatever the halves hold, the check refuses them or passes
            // them, never a crash inside libtss2-mu.
            let _ = pair.checked();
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
    let Ok(value) = atomos_json::from_slice::<atomos_json::Value>(json) else {
        return false;
    };
    let Some(entries) = value.get("sha256").and_then(atomos_json::Value::as_array) else {
        return false;
    };
    entries.iter().any(|entry| {
        entry.get("pcrs") == Some(&atomos_json::json!([11]))
            && entry
                .get("pkfp")
                .and_then(atomos_json::Value::as_str)
                .is_some_and(|text| {
                    text.eq_ignore_ascii_case(&atomos_hexadecimal::encode(fingerprint))
                })
            && entry
                .get("pol")
                .and_then(atomos_json::Value::as_str)
                .is_some_and(|text| {
                    text.eq_ignore_ascii_case(&atomos_hexadecimal::encode(approved))
                })
    })
}

/// The public half of a kept key `KeyBlob::read` read, and the rest: a
/// `TPM2B_PUBLIC`, framed by its own size.
fn public_half(kept: &[u8]) -> (&[u8], &[u8]) {
    let size = kept
        .first_chunk::<2>()
        .map_or(0, |size| usize::from(u16::from_be_bytes(*size)));
    kept.split_at((2 + size).min(kept.len()))
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
