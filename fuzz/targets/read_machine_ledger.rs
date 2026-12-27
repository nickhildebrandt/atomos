// SPDX-License-Identifier: Apache-2.0

//! A machine's ledger entry as the planner and the plane read it (roadmap
//! M16.2, §7: every parser boundary): bytes a log handed over, which its
//! writer -- the machine -- or anything that wrote its store may have
//! made. Whatever they are, the reader refuses them or reads them -- never
//! a crash -- and an entry it read, written again, is the very input: one
//! entry, one way of being written. Two of them read are a path, or the
//! step out of order named.

use atomos_machine_ledger as ledger;

/// One run: the input as one entry, and its halves as two in a row.
fn exercise(data: &[u8]) {
    if let Ok(entry) = ledger::read(data) {
        assert_eq!(entry.text().as_bytes(), data);
    }
    let (first, second) = data.split_at(data.len() / 2);
    if let (Ok(first), Ok(second)) = (ledger::read(first), ledger::read(second)) {
        let _ = ledger::path(&[first, second]);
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
        eprintln!("read_machine_ledger: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
