// SPDX-License-Identifier: Apache-2.0

//! A vault's file as atomos reads it before any key is derived (§7: every
//! parser boundary; M0.17): its header, the Argon2id parameters and salt in
//! it, the sealed master key, each entry's name and sealed value, the seal.
//! The file is committed beside the project and may be anyone's; the reading
//! ends in the names or in an error. What comes after -- the key derived
//! with a gibibyte of memory -- is not run here: a header that parses is all
//! the fuzzer needs to have reached.
//!
//! Checksums: none.

use atomos_vault::Vault;

/// One run: the bytes as a vault's file.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Vault::names(text);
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
        eprintln!("read_vault: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
