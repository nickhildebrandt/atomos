// SPDX-License-Identifier: Apache-2.0

//! What Git answers the CI's driver when it reads the tree a commit holds
//! from the index (decision 0200): `git ls-files --stage -z`, each entry's
//! mode, object, stage and path, and `git cat-file --batch`, each object's
//! header and bytes. The first byte picks which. Git writes both, from an
//! index and objects whoever changes the checkout makes. Whatever they are,
//! they are refused, or each regular file of the index is named by an
//! object and a path, and each object's bytes are no more than the answer
//! held.
//!
//! Checksums: none.

use atomos_ci::repository::{batch, staged};

/// One run: the rest of the input read as the first byte picks.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    if pick % 2 == 0 {
        if let Ok(entries) = staged(rest) {
            for (object, path) in &entries {
                assert!(
                    !object.is_empty() && !path.is_empty(),
                    "{object:?} {path:?}"
                );
            }
        }
    } else if let Ok(objects) = batch(rest) {
        let held: usize = objects.iter().map(Vec::len).sum();
        assert!(held <= rest.len(), "no object is more than the answer held");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
