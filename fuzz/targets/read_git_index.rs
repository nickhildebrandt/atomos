// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-811. Technique: property. Oracle: invariant.
//!
//! A checkout's index and a `.git` file, as the input check and the copy
//! read a person's checkout to judge its sources by what Git records
//! (`atomos-git-object`'s `index::Index::read` and `index::gitdir`;
//! CONTRIBUTING.md 7: every parser boundary; roadmap M2.42). The first
//! byte picks, by its remainder divided by three: none the rest as it
//! came to `Index::read`; one the rest to `Index::read` with its trailer
//! made the SHA-1 of what it closes, so that the reading goes past it; two
//! the rest to `gitdir`. What is checked, and nothing more:
//!
//! - the bytes are read or refused with a refusal that says itself, never
//!   a panic;
//! - an index read holds its entries in Git's order, each path one Git
//!   records -- never empty, absolute, or with an empty, `.` or `..` part
//!   --, each entry of stage 0 looked up by its path to its mode and every
//!   directory above it holding it;
//! - a `.git` file read names a Git directory of one line, neither empty
//!   nor with a NUL.
//!
//! Checksums: the index's SHA-1 trailer, recomputed by `closed` over the
//! input's index before it is read where the first byte says so.

use atomos_cryptography::digest::GitHashing;
use atomos_git_object::index::{self, Index, Stage};

/// One run.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 3 {
        0 => read(rest),
        1 => read(&closed(rest)),
        _ => match index::gitdir(rest) {
            Ok(directory) => assert!(
                !directory.is_empty()
                    && !directory
                        .iter()
                        .any(|byte| matches!(byte, b'\0' | b'\n' | b'\r')),
                "{directory:?}"
            ),
            Err(refused) => assert!(!refused.to_string().is_empty(), "a refusal says itself"),
        },
    }
}

/// `bytes` read as an index, and what is read held to the invariants.
fn read(bytes: &[u8]) {
    let index = match Index::read(bytes) {
        Ok(index) => index,
        Err(refused) => {
            assert!(!refused.to_string().is_empty(), "a refusal says itself");
            return;
        }
    };
    for pair in index.entries().windows(2) {
        if let [before, after] = pair {
            assert!(
                (&before.path, before.stage) < (&after.path, after.stage),
                "Git's order"
            );
        }
    }
    for entry in index.entries() {
        assert!(
            !entry.path.is_empty()
                && entry
                    .path
                    .split(|byte| *byte == b'/')
                    .all(|part| !matches!(part, b"" | b"." | b"..")),
            "{:?}",
            entry.path
        );
        if entry.stage == Stage::Recorded {
            assert_eq!(index.recorded(&entry.path), Some(entry.mode));
            let mut above = entry.path.as_slice();
            while let Some(slash) = above.iter().rposition(|byte| *byte == b'/') {
                above = &above[..slash];
                assert!(index.holds_below(above), "{above:?}");
            }
            assert!(index.holds_below(b""));
        }
    }
}

/// `index` with its last 20 bytes the SHA-1 of the bytes before them, as
/// Git closes an index -- as it came where it is shorter.
fn closed(index: &[u8]) -> Vec<u8> {
    let mut closed = index.to_vec();
    if let Some(body) = closed.len().checked_sub(20) {
        let mut trailer = GitHashing::index();
        trailer.update(&closed[..body]);
        closed[body..].copy_from_slice(&trailer.finish());
    }
    closed
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
