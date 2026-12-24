// SPDX-License-Identifier: Apache-2.0

//! The project's recovery key as a person types it back from paper (Q-384):
//! white space anywhere, one case, Bech32m's alphabet and checksum, the
//! human-readable part, and the five-bit values regrouped into a seed --
//! then, where it is one, the key it makes and the form it prints in again.
//! What is typed is anyone's: a mistake, or a paper someone else wrote.
//!
//! Checksums: the Bech32m checksum of its six last characters (BIP-350) over
//! the prefix and the data.

use atomos_vault::administrator::RecoveryKey;

/// One run: the bytes as a typed recovery key.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(key) = RecoveryKey::read(text)
    {
        let _ = key.public();
        let _ = key.printed();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
