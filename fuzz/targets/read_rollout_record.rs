// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-UPDATE-224. Technique: fuzz. Oracle: invariant.
//!
//! What a driver started again reads (§7: every parser boundary, decision
//! 0359): a rollout's record, read as the course it keeps or refused by the
//! line it is not.
//!
//! A record read is its one text: written again, byte for byte the input.
//!
//! Checksums: none.

use atomos_rollout::record::read;

/// One run: read the input as a record.
fn exercise(data: &[u8]) {
    if let Ok(record) = read(data) {
        assert_eq!(record.text().as_bytes(), data);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
