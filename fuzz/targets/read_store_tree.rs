// SPDX-License-Identifier: Apache-2.0

//! A tree of the project store as a replica reads it from its objects or
//! from whoever sends it one (decision 0375, §7: every parser boundary).
//! Whatever the bytes are, the reader refuses them or reads them -- never
//! a crash -- and what it read is written again as the very bytes it was
//! read from: a tree has one encoding, and so one name.
//!
//! Checksums: none.

use atomos_project_store::object::Kind;
use atomos_project_store::tree::read;

/// One run: read the input as a tree, and write it again.
fn exercise(data: &[u8]) {
    if let Ok(tree) = read(data) {
        assert_eq!(tree.bytes(), data, "read only as written in its one way");
        assert_eq!(tree.name(), Kind::Tree.name(data));
        assert_ne!(tree.name(), Kind::Blob.name(data), "a tree is no blob");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
