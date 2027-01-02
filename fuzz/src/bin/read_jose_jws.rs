// SPDX-License-Identifier: Apache-2.0

//! A JSON Web Signature as `atomos_cryptography::jose` reads it (RFC 7515;
//! §7: every parser boundary; decision 0280 section 3): any bytes are read
//! in the compact or the flattened serialisation, or refused, never a
//! panic; a JWS read is written again in both serialisations and reads as
//! itself; its header is read or refused by its reason; and no key verifies
//! it that did not sign it -- the process's own key signed none of the
//! input.
//!
//! Verifies: REQ-CRYPTO-261. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: its layer is the JWS signature, a code under a key,
//! no checksum.

use std::sync::OnceLock;

use atomos_cryptography::jose::{Jwk, Jws};
use atomos_cryptography::policy::SignatureScheme;
use atomos_cryptography::policy::keys::KeyKind;

/// One key for the process: a key the input cannot have signed with.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn key() -> &'static Jwk {
    static KEY: OnceLock<Jwk> = OnceLock::new();
    KEY.get_or_init(|| {
        let der = atomos_cryptography::key::PrivateKey::made(KeyKind::FuzzTarget)
            .and_then(|key| key.public())
            .and_then(|public| public.der())
            .expect("a key");
        Jwk::from_der(SignatureScheme::EcdsaP384Sha384, &der).expect("a JWK")
    })
}

/// One run.
fn exercise(data: &[u8]) {
    let Ok(jws) = Jws::read(data) else {
        return;
    };
    assert_eq!(Jws::read(jws.compact().as_bytes()).as_ref(), Ok(&jws));
    assert_eq!(Jws::read(&jws.flattened()).as_ref(), Ok(&jws));
    let input = jws.signing_input();
    assert_eq!(input.iter().filter(|byte| **byte == b'.').count(), 1);
    // A header is read or refused by its reason; a key it carries is one
    // atomos verifies by, and never the process's own.
    if let Ok(header) = jws.header() {
        assert_ne!(header.key.as_ref(), Some(key()));
    }
    assert!(!jws.verified_by(key()));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
