// SPDX-License-Identifier: Apache-2.0

//! A request's body as atomos-acme's server reads it (§7: every parser
//! boundary; decision 0385): any bytes are read as a flattened JWS of RFC
//! 8555 section 6.2's form or refused, never a panic; a refusal is answered
//! with a problem of the ACME error registry, a 400 or a 403; a request
//! read verifies by no key but the one that signed it, and the harness's
//! key signed none of the input.
//!
//! Verifies: REQ-ACME-2, REQ-ACME-3. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none: its layer is the JWS signature, a code under a key,
//! no checksum.

use std::sync::OnceLock;

use atomos_acme::harness::Software;
use atomos_acme::jws::Unverified;
use atomos_cryptography::jose::Signer as _;

/// One key for the process: a key the input cannot have signed with.
fn key() -> &'static Software {
    static KEY: OnceLock<Software> = OnceLock::new();
    KEY.get_or_init(|| Software::new().expect("a key"))
}

/// One run.
fn exercise(data: &[u8]) {
    match Unverified::read(data) {
        Ok(request) => {
            assert!(!request.verified_by(key().key()));
            assert!(request.is_fetch() == request.payload().is_empty());
        }
        Err(refusal) => {
            let problem = refusal.problem();
            assert!(matches!(problem.http_status(), 400 | 403), "{problem}");
            assert!(!problem.detail.is_empty());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
