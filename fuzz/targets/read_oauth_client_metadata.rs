// SPDX-License-Identifier: Apache-2.0

//! A client's metadata, as the provider reads what configuration delivers
//! (RFC 7591 section 2; RFC 8705 section 2.1.2) (§7: every parser boundary;
//! decision 0280 section 3): any bytes are read or refused, never a panic;
//! and what is read, written again, reads and is written alike.
//!
//! Verifies: REQ-IDENTITY-173. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: JSON carries no checksum.

use atomos_oauth::client::Metadata;

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(metadata) = Metadata::read(data) {
        // Keys of a JWK Set atomos does not verify by are left aside as it
        // is read, and not written: what is written once is written alike.
        let written = metadata.write();
        assert_eq!(
            Metadata::read(&written).map(|again| again.write()),
            Ok(written)
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
