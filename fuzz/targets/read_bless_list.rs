// SPDX-License-Identifier: Apache-2.0

//! The list of what `cargo xtask golden regenerate` wrote, as `golden verify`
//! reads it where the files arrived (decision 0252): whoever brought it
//! wrote it.
//! Whatever it is, it is read or refused, and a path read is one of the
//! tree's -- never absolute, never above the root.
//!
//! Checksums: none.

use atomos_ci::bless::read;

/// One run: the input read.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(entries) = read(&text) {
        for (path, _) in entries {
            assert!(
                !path.starts_with('/') && !path.split('/').any(|part| part == ".."),
                "a path out of the tree: {path:?}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
