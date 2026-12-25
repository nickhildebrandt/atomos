// SPDX-License-Identifier: Apache-2.0

//! A machine's sealed early key (Q-399) as the keyring reads it at every
//! start, before it asks for a passphrase's derivation (§7: every parser
//! boundary): one line kept in a ZFS user property of the machine's first
//! pool, which is not sealed -- anyone holding the disk writes it. What it
//! is, the Argon2id header saying how the key it is sealed with is derived,
//! and what is sealed, in base64.
//!
//! The line is read whole, or refused, before one byte of a derivation is
//! spent on it: a line read asks for a cost within the vault's floor and
//! ceiling (decision 0001), and written again it reads as the same sealed
//! key. No key is derived here -- a derivation is a gibibyte and seconds,
//! which no fuzzer affords millions of times an hour (as `read_vault`
//! stops where a key is needed); the seal is held by the vault's own tests.
//! Its seeds are a line as atomos writes it at the floor, the same at the
//! ceiling, one pass below the floor and one above the ceiling, a body that
//! is no base64, and a line of two parts.
//!
//! Checksums: none.

use atomos_vault::SealedEarlyKey;

fn exercise(data: &[u8]) {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(sealed) = SealedEarlyKey::read(line) else {
        return;
    };
    let cost = sealed.cost();
    assert!(
        cost.is_sound() && cost.is_bounded(),
        "a derivation outside the vault's bounds read: {cost}"
    );
    assert_eq!(
        SealedEarlyKey::read(&sealed.to_string()).ok(),
        Some(sealed),
        "a sealed early key written again that reads as another"
    );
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
        eprintln!("read_early_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
