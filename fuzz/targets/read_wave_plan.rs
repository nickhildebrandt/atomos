// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-UPDATE-217. Technique: fuzz. Oracle: invariant.
//!
//! What the executor of a Management Server and a person resuming a halted
//! rollout read (§7: every parser boundary, decision 0359): a wave plan's
//! text, read as the plan or refused by the line it is not.
//!
//! A plan read is its one text: written again, byte for byte the input,
//! and its digest the SHA-256 of the input.

use atomos_rollout::text::read;

/// One run: read the input as a plan.
fn exercise(data: &[u8]) {
    if let Ok(plan) = read(data) {
        assert_eq!(plan.text().as_bytes(), data);
        assert_eq!(plan.digest(), atomos_cryptography::digest::sha256(data));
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
        eprintln!("read_wave_plan: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
