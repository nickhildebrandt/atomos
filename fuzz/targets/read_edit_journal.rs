// SPDX-License-Identifier: Apache-2.0

//! The journal of a write of several files the configuration editor left
//! where a crash cut it short (`atomos_config::edit::Journal`, decision
//! 0101): read by the next atomos command that reads a configuration of its
//! directory, and so a file anyone who can write there -- a repository
//! cloned, say -- may have put there (§7: every parser boundary).
//!
//! Recovery checks a journal's seal first, under the user's journal key,
//! and reads its text only where the seal opens: no bytes open without the
//! key, and checking never panics. The reader answers or refuses, never
//! panics; what it answers, written again, reads as the very journal it
//! was, and sealed under the key, opens as that text. No file, no clock:
//! the key is made once, in memory. A seed is a journal of a project's
//! file and its vault, and one of a file made and one taken away.
//!
//! Checksums: none.

use std::path::Path;

use atomos_config::edit::{Journal, JournalKey};

/// The directory and the write every input is checked as of.
const DIRECTORY: &str = "/srv/office";
const WRITE: &str = "1-1-00";

fn exercise(key: &JournalKey, data: &[u8]) {
    let directory = Path::new(DIRECTORY);
    assert!(
        Journal::authenticated(key, directory, WRITE.as_bytes(), data).is_none(),
        "bytes that open as a journal without the key's seal"
    );
    let Ok(journal) = Journal::read(Path::new("journal"), data) else {
        return;
    };
    let written = journal.written();
    let again = Journal::read(Path::new("journal"), written.as_bytes());
    assert!(
        again.as_ref().is_ok_and(|again| *again == journal),
        "a journal read that does not read again as it was written"
    );
    assert!(
        journal.paths().all(Path::is_absolute),
        "a path not absolute"
    );
    let sealed = journal.sealed(key, directory, WRITE);
    assert!(
        sealed.as_ref().is_ok_and(|sealed| {
            Journal::authenticated(key, directory, WRITE.as_bytes(), sealed.as_bytes())
                == Some(written.as_bytes())
        }),
        "a journal sealed under the key that does not open as its text"
    );
}

/// The key every input is checked under, or the end of the run.
fn key() -> JournalKey {
    JournalKey::generated().unwrap_or_else(|error| {
        eprintln!("read_edit_journal: no key: {error}");
        std::process::exit(3);
    })
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    let key = key();
    afl::fuzz!(|data: &[u8]| {
        exercise(&key, data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let key = key();
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_edit_journal: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&key, &data);
}
