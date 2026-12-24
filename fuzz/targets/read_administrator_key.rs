// SPDX-License-Identifier: Apache-2.0

//! An administrator's public key as the project's file writes it (decision
//! 0057), `ssh-ed25519 <base64>` and a comment: the base64, the wire blob
//! inside it and its Ed25519 key -- then, where it is one, the curve point
//! the vault is encrypted to it by. The project's file is anyone's who
//! commits to it.
//!
//! Checksums: none.

use atomos_vault::administrator::PublicKey;

/// One run: the bytes as a key's line.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(key) = PublicKey::read(text)
    {
        let _ = key.fingerprint();
        let _ = PublicKey::from_blob(&key.blob());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
