// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-285. Technique: property. Oracle: relation.
//! The device key's escrow as recovery reads it from an ESP (§7: every
//! parser boundary; decision 0258 as amended 2026-12-24), through
//! `Escrow::read`: an escrow read is the text it reads from when written
//! again. The ESP is not signed, so whoever held the disk wrote this text.
//!
//! Checksums: none: its `device` line is the key's fingerprint, held to the
//! key a recipient opens, and each recipient's wrapping is sealed by a code
//! under a key; nothing is a checksum over these bytes.

use atomos_vault::Escrow;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(escrow) = Escrow::read(text) {
        assert_eq!(escrow.written(), text, "an escrow written again differs");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
