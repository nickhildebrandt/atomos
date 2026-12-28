// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-346. Technique: property. Oracle: relation.
//! The device's key wrap as the keyring reads it from each ESP of the boot
//! set where a passphrase opens the vault (§7: every parser boundary;
//! D-20261224-0120), through `KeyWrap::read`: a wrap read is the text it
//! reads from when written again, and no longer than the largest the
//! keyring reads. The ESP is not signed, so whoever held the disk wrote
//! this text.
//!
//! Checksums: none: its layer is AES-256-GCM-SIV's tag, a code under a key,
//! no checksum.

use atomos_vault::KeyWrap;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(wrap) = KeyWrap::read(text) {
        assert_eq!(wrap.written(), text, "a key wrap written again differs");
        assert!(
            text.len() <= KeyWrap::LARGEST,
            "a key wrap read beyond the largest"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
