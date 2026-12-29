// SPDX-License-Identifier: Apache-2.0

//! What an endorsement key's certificate index holds, as atomos-attestation
//! reads it (§7: every parser boundary; the TCG EK Credential Profile 2.5,
//! §2.2.1.5): one certificate's DER at its start, cut by its own length
//! from whatever padding its maker left after it -- the bytes a TPM's maker
//! wrote, which atomos hands on to a verifier. Read or refused, never a
//! panic; what reads is a prefix of the input that begins with a
//! SEQUENCE's tag and is as long as its header says. Its seeds are a short
//! SEQUENCE, a long one padded with ones as a TPM's index is, and one cut
//! short.
//!
//! Checksums: none.

use atomos_attestation::endorsement::certificate;

/// One run: read the input as an index's contents.
fn exercise(data: &[u8]) {
    let Ok(read) = certificate(data) else {
        return;
    };
    assert!(data.starts_with(read));
    assert_eq!(read.first(), Some(&0x30));
    assert!(read.len() >= 2);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
