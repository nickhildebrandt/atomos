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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
