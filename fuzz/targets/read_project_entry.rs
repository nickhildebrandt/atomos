// SPDX-License-Identifier: Apache-2.0

//! An entry of the project ledger as a replica receives it (decision 0349,
//! §7: every parser boundary): a statement read as an entry of its kind,
//! and the same bytes judged as the first entry of a ledger whose project
//! keeps an empty admission register (decision 0379). Whatever the bytes
//! are, the entry's reader refuses them or reads them -- never a crash --
//! and what it read is written again as the very statement it was read
//! from: an entry has one writing. Judged, the bytes are refused -- the
//! empty register names nobody who may sign -- and the ledger stays as it
//! was.
//!
//! Checksums: none.

use atomos_project_ledger::entry::Entry;
use atomos_project_ledger::verify::State;
use atomos_register::kept::Read;

/// One run: read the input as an entry, and judge it at position nought.
fn exercise(data: &[u8]) {
    if let Ok(signed) = atomos_statement::read(data)
        && let Ok(entry) = Entry::read(signed.statement())
    {
        assert_eq!(
            entry.statement().as_ref().ok(),
            Some(signed.statement()),
            "an entry is written as it was read"
        );
    }
    let mut state = State::new(Read::empty("office"));
    let verdict = state.accept(data);
    assert!(
        matches!(&verdict, Err(refused) if refused.position == 0),
        "the empty register names nobody who may sign"
    );
    assert_eq!(state.position(), 0);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
