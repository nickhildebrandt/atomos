// SPDX-License-Identifier: Apache-2.0

//! A pushed authorisation request, as the provider reads its body (RFC 9126
//! section 2.1) (§7: every parser boundary; decision 0280 section 3): any
//! bytes are read or refused, never a panic; and what is read, written
//! again, reads as itself.
//!
//! Verifies: REQ-IDENTITY-337. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: a form carries no checksum, and a client assertion in
//! it is only read, its signature checked elsewhere.

use atomos_oauth::pushed::Request;

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(request) = Request::read(data) {
        assert_eq!(
            Request::read(request.write().as_bytes()).as_ref(),
            Ok(&request)
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
