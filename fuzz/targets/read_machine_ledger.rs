// SPDX-License-Identifier: Apache-2.0

//! A machine's ledger entry as the planner and the plane read it (roadmap
//! M16.2, §7: every parser boundary): bytes a log handed over, which its
//! writer -- the machine -- or anything that wrote its store may have
//! made. Whatever they are, the reader refuses them or reads them -- never
//! a crash -- and an entry it read, written again, is the very input: one
//! entry, one way of being written. Two of them read are a path, or the
//! step out of order named.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
