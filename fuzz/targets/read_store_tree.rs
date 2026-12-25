// SPDX-License-Identifier: Apache-2.0

//! A tree of the project store as a replica reads it from its objects or
//! from whoever sends it one (decision 0375, §7: every parser boundary).
//! Whatever the bytes are, the reader refuses them or reads them -- never
//! a crash -- and what it read is written again as the very bytes it was
//! read from: a tree has one encoding, and so one name.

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
        eprintln!("read_store_tree: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
