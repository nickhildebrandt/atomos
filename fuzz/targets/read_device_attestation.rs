// SPDX-License-Identifier: Apache-2.0

//! device-attest-01's attestation object as atomos-acme reads it for the CA
//! (draft-ietf-acme-device-attest-03; §7: every parser boundary; decision
//! 0385): any bytes are read as a WebAuthn attestation object of the `tpm`
//! format or refused by the rule they break, never a panic; an object read,
//! written again in RFC 8949's deterministic form, reads as itself, and an
//! input in that form is written back byte for byte.
//!
//! Verifies: REQ-ACME-16. Technique: fuzz. Oracle: invariant, relation.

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
        eprintln!("read_device_attestation: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
