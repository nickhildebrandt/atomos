// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-UPDATE-224. Technique: fuzz. Oracle: invariant.
//!
//! What a driver started again reads (§7: every parser boundary, decision
//! 0359): a rollout's record, read as the course it keeps or refused by the
//! line it is not.
//!
//! A record read is its one text: written again, byte for byte the input.

use atomos_rollout::record::read;

/// One run: read the input as a record.
fn exercise(data: &[u8]) {
    if let Ok(record) = read(data) {
        assert_eq!(record.text().as_bytes(), data);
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
        eprintln!("read_rollout_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
