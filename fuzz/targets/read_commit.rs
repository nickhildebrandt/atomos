// SPDX-License-Identifier: Apache-2.0

//! A Git commit object as `git cat-file commit` gives it: its headers, the
//! committer's time, and the `gpgsig` header with its continued lines taken
//! out of what was signed. A commit is anyone's who pushes.
//!
//! Checksums: none.

use atomos_vault::administrator::Commit;

/// One run: the bytes as a commit object.
fn exercise(data: &[u8]) {
    if let Ok(commit) = Commit::read(data) {
        let _ = commit.signer(
            &[],
            atomos_vault::administrator::Day::at(commit.committed()),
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
        eprintln!("read_commit: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
