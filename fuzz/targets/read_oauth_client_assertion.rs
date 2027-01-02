// SPDX-License-Identifier: Apache-2.0

//! A client assertion, as the provider reads `client_assertion` (RFC 7523
//! as RFC 10070 updates it) (§7: every parser boundary; decision 0280
//! section 3): any bytes are read or refused, never a panic; and what is
//! read, written again, reads as itself.
//!
//! Verifies: REQ-IDENTITY-338. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: its layer is the JWS signature, a code under a key, no
//! checksum, checked only once it is read.

use atomos_oauth::assertion::Assertion;

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(assertion) = Assertion::read(data) {
        assert_eq!(
            Assertion::read(assertion.compact().as_bytes()).as_ref(),
            Ok(&assertion)
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
