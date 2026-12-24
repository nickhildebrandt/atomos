// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TPM-17. Technique: property. Oracle: relation.
//! The vault's seal as the keyring reads it from each ESP before the TPM
//! loads it (§7: every parser boundary; decision 0258 as amended
//! 2026-12-23), through `vault::Sealed::read`: a seal read is the bytes it
//! reads from when written again, and no longer than the largest the
//! keyring reads. The ESP is not signed, so whoever held the disk wrote
//! these bytes.

use atomos_tpm::vault::{LARGEST, Sealed};

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(sealed) = Sealed::read(data) {
        assert_eq!(sealed.to_bytes(), data, "a seal written again differs");
        assert!(data.len() <= LARGEST, "a seal read beyond the largest");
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
        eprintln!("read_vault_seal: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
