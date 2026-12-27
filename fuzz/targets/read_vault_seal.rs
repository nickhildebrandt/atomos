// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TPM-17. Technique: property. Oracle: relation.
//! The vault's seal as the keyring reads it from each ESP before the TPM
//! loads it (§7: every parser boundary; decision 0258 as amended
//! 2026-12-23), through `vault::Sealed::read`: a seal read is the bytes it
//! reads from when written again, and no longer than the largest the
//! keyring reads. The ESP is not signed, so whoever held the disk wrote
//! these bytes.
//!
//! Checksums: none: the seal's private half carries the integrity HMAC of
//! TPM 2.0, which only the TPM checks, when it loads the seal.

use atomos_tpm::vault::{LARGEST, Sealed};

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(sealed) = Sealed::read(data) {
        assert_eq!(sealed.to_bytes(), data, "a seal written again differs");
        assert!(data.len() <= LARGEST, "a seal read beyond the largest");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
