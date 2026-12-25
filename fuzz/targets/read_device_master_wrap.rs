// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-284. Technique: property. Oracle: relation.
//! The device's master wrap as the keyring reads it from the ESP whose seal
//! opened (§7: every parser boundary; decision 0258 as amended 2026-12-24),
//! through `MasterWrap::read`: a wrap read is the text it reads from when
//! written again, and no longer than the largest the keyring reads. The ESP
//! is not signed, so whoever held the disk wrote this text.

use atomos_vault::MasterWrap;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(wrap) = MasterWrap::read(text) {
        assert_eq!(wrap.written(), text, "a master wrap written again differs");
        assert!(
            text.len() <= MasterWrap::LARGEST,
            "a master wrap read beyond the largest"
        );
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
        eprintln!("read_device_master_wrap: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
