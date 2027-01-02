// SPDX-License-Identifier: Apache-2.0

//! An authorisation request, inline or by reference, as the provider reads
//! the query of its authorisation endpoint (RFC 6749 section 4.1.1; RFC
//! 7636; RFC 9126 section 4) (§7: every parser boundary; decision 0280
//! section 3): any bytes are read or refused, never a panic; and what is
//! read, written again, reads as itself.
//!
//! Verifies: REQ-IDENTITY-337. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: a query carries no checksum.

use atomos_oauth::authorisation::Asked;

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(asked) = Asked::read(data) {
        assert_eq!(Asked::read(asked.write().as_bytes()).as_ref(), Ok(&asked));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
