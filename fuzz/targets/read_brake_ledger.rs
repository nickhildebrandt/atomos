// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's ledger as an executor reads it from the ESP
//! (decision 0097, §7: every parser boundary): bytes anything that wrote
//! the ESP may have left. Whatever they are, the reader refuses them or
//! reads entries each chained to the one before -- never a crash -- and
//! what it read, written out again, reads back the same; and every entry it
//! read is one the writer keeps (`Ledger::append`), the round trip both
//! ways.
//!
//! Checksums: the SHA-256 of each entry's line, which the next entry names,
//! a chain the first entry begins unchecked.

use atomos_brake::ledger::Ledger;

/// One run: read the ledger, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(ledger) = Ledger::read(data) {
        for pair in ledger.entries().windows(2) {
            assert_eq!(pair[1].sequence, pair[0].sequence + 1);
            assert_eq!(pair[1].previous, pair[0].digest());
        }
        let again = Ledger::read(ledger.text().as_bytes());
        assert!(again.is_ok_and(|again| again == ledger));
        let mut kept = Ledger::default();
        for entry in ledger.entries() {
            assert!(kept.append(entry.at, entry.record.clone()).is_ok());
        }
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
