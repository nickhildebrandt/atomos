// SPDX-License-Identifier: Apache-2.0

//! What Git answers the CI's driver when it reads the tree a commit holds
//! from the index (decision 0200): `git ls-files --stage -z`, each entry's
//! mode, object, stage and path, and `git cat-file --batch`, each object's
//! header and bytes; and what it answers when the secrets stage asks what
//! a commit changed, `git diff-tree -z`'s raw difference, each path's
//! header and its paths. The first byte picks which, by its remainder
//! divided by four: one `cat-file`, three the raw difference, an even one
//! `ls-files`. Git writes them all, from an index, objects and commits
//! whoever changes the checkout makes. Whatever they are, they are
//! refused, or each regular file of the index is named by an object and a
//! path, each object's bytes are no more than the answer held, and each
//! changed path is named, a rename's with the path it came from.
//!
//! Checksums: none.

use atomos_ci::repository::{batch, raw, staged};

/// One run: the rest of the input read as the first byte picks.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 4 {
        0 | 2 => {
            if let Ok(entries) = staged(rest) {
                for (object, path) in &entries {
                    assert!(
                        !object.is_empty() && !path.is_empty(),
                        "{object:?} {path:?}"
                    );
                }
            }
        }
        1 => {
            if let Ok(objects) = batch(rest) {
                let held: usize = objects.iter().map(Vec::len).sum();
                assert!(held <= rest.len(), "no object is more than the answer held");
            }
        }
        _ => {
            if let Ok(changes) = raw(rest) {
                for change in &changes {
                    assert!(!change.path.is_empty(), "{change:?}");
                    assert_eq!(
                        change.from.is_some(),
                        matches!(change.status, 'R' | 'C'),
                        "{change:?}"
                    );
                }
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
