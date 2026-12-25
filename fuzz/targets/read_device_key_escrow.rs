// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-285. Technique: property. Oracle: relation.
//! The device key's escrow as recovery reads it from an ESP (§7: every
//! parser boundary; decision 0258 as amended 2026-12-24), through
//! `Escrow::read`: an escrow read is the text it reads from when written
//! again. The ESP is not signed, so whoever held the disk wrote this text.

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
        eprintln!("read_device_key_escrow: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
