// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-UPDATE-217. Technique: fuzz. Oracle: invariant.
//!
//! What the executor of a Management Server and a person resuming a halted
//! rollout read (§7: every parser boundary, decision 0359): a wave plan's
//! text, read as the plan or refused by the line it is not.
//!
//! A plan read is its one text: written again, byte for byte the input,
//! and its digest the SHA-256 of the input.
//!
//! Checksums: none.

use atomos_rollout::text::read;

/// One run: read the input as a plan.
fn exercise(data: &[u8]) {
    if let Ok(plan) = read(data) {
        assert_eq!(plan.text().as_bytes(), data);
        assert_eq!(plan.digest(), atomos_cryptography::digest::content(data));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
