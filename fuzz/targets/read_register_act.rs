// SPDX-License-Identifier: Apache-2.0

//! An act of the admission register and an entry of its log, as every
//! acceptor and relying party reads one that anybody brings it (decision
//! 0379, §7: every parser boundary): whatever the bytes are, each reader
//! refuses them or reads them -- never a crash -- and what it read, written
//! again, is the very text it was read from, as an act and an entry have
//! one writing each.

use atomos_register::{act, entry};

/// One run: read the input as an act and as an entry.
fn exercise(data: &[u8]) {
    if let Ok(read) = act::read(data) {
        assert_eq!(read.text().as_bytes(), data);
        assert!(!read.signatures.is_empty() && read.signatures.len() <= act::SIGNATURES);
    }
    if let Ok(read) = entry::read(data) {
        assert_eq!(read.text().as_bytes(), data);
        assert!(read.alarms.len() <= entry::ALARMS);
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
        eprintln!("read_register_act: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
