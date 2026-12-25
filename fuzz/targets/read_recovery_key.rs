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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_recovery_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
