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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
