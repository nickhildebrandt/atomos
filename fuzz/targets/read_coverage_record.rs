// SPDX-License-Identifier: Apache-2.0

//! A run's coverage record as `atomos coverage show --record` reads it
//! (roadmap M3.154; §7: every parser boundary): a file `atomos test
//! --report coverage=` wrote, or anything put in its place. Whatever
//! the bytes are, the reader refuses them or reads connections each named
//! by the configuration's grammar -- never a crash -- and what it read,
//! written out again, reads back the same.
//!
//! Checksums: none.

use atomos_config::coverage::record;

/// One run: read the record, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(read) = record::read(data) {
        for connection in &read.connections {
            assert!(connection.test.starts_with("tests:"));
        }
        let again = record::read(read.json().as_bytes());
        assert!(again.is_ok_and(|again| again == read));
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
        eprintln!("read_coverage_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
