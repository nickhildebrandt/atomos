// SPDX-License-Identifier: Apache-2.0

//! An entry of the project ledger as a replica receives it (decision 0349,
//! §7: every parser boundary): a statement read as an entry of its kind,
//! and the same bytes judged as the first entry of a ledger. Whatever the
//! bytes are, the entry's reader refuses them or reads them -- never a
//! crash -- and what it read is written again as the very statement it was
//! read from: an entry has one writing. Judged, the bytes are accepted or
//! refused, and a ledger refuses them without changing.

use atomos_project_ledger::entry::Entry;
use atomos_project_ledger::verify::State;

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
    let mut state = State::new();
    match state.accept(data) {
        Ok(accepted) => {
            assert_eq!(accepted.position, 0);
            assert_eq!(state.position(), 1);
        }
        Err(refused) => {
            assert_eq!(refused.position, 0);
            assert_eq!(state.position(), 0);
        }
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
        eprintln!("read_project_entry: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
