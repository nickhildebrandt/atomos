// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-UPDATE-101. Technique: fuzzing. Oracle: the round trip.
//!
//! The velocity brake's ledger as an executor reads it from its log on the
//! ESP, and the project's record of it as the command line reads it
//! (decisions 0097 and 0307, §7: every parser boundary): bytes anything
//! that wrote the ESP, or the project's directory, may have left. Whatever
//! they are, each reader refuses them or reads entries -- never a crash --
//! and what it read, written out again, reads back the same; and every
//! entry it read is one the writer keeps (`Ledger::append`), the round trip
//! both ways. The log's leaves are the input's lines, an empty one padding;
//! a record's entries are read past its last line's SHA-256 alone, which a
//! seed of a record carries.

use atomos_brake::ledger::Ledger;

/// One run: read the record and the leaves, and hold what is read to what
/// it says.
fn exercise(data: &[u8]) {
    if let Ok(record) = Ledger::read(data) {
        let again = Ledger::read(record.text().as_bytes());
        assert!(again.is_ok_and(|again| again.entries() == record.entries()));
        kept_again(&record);
    }
    let leaves: Vec<Vec<u8>> = data
        .split(|byte| *byte == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    if let Ok(ledger) = Ledger::of_leaves(7, &leaves, Some(3)) {
        assert_eq!(ledger.length(), 7 + leaves.len() as u64);
        assert_eq!(ledger.anchor(), Some(3));
        for entry in ledger.entries() {
            let place = usize::try_from(entry.index - 7).unwrap_or(usize::MAX);
            assert_eq!(leaves[place], entry.leaf().into_bytes());
        }
        kept_again(&ledger);
    }
}

/// Every entry `ledger` read appended again, to a ledger of its own: each
/// one the writer keeps, its leaf the same.
fn kept_again(ledger: &Ledger) {
    let mut kept = Ledger::default();
    for entry in ledger.entries() {
        assert!(kept.append(entry.at, entry.record.clone()).is_ok());
        assert_eq!(
            kept.appended().last().map(Vec::as_slice),
            Some(entry.leaf().as_bytes())
        );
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
        eprintln!("read_brake_ledger: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
