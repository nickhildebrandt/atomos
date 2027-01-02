// SPDX-License-Identifier: Apache-2.0

//! device-attest-01's attestation object as atomos-acme reads it for the CA
//! (draft-ietf-acme-device-attest-03; §7: every parser boundary; decision
//! 0385): any bytes are read as a WebAuthn attestation object of the `tpm`
//! format or refused by the rule they break, never a panic; an object read,
//! written again in RFC 8949's deterministic form, reads as itself, and an
//! input in that form is written back byte for byte.
//!
//! Verifies: REQ-ACME-16. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: what binds the object -- its signature and the key
//! authorisation's digest -- is a code under a key, verified past the
//! reader.

use atomos_acme::attestation::{read, write};

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(object) = read(data) {
        let written = write(&object);
        assert_eq!(read(&written).as_ref(), Ok(&object));
        let deterministic = atomos_cbor::read(
            data,
            &atomos_cbor::Admission {
                depth: 4,
                length: atomos_acme::attestation::LENGTH,
                tags: &[],
                floats: false,
                form: Some(atomos_cbor::Form::Deterministic),
            },
        )
        .is_ok();
        if deterministic {
            assert_eq!(written, data);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
