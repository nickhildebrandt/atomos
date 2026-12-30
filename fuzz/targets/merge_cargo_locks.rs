// SPDX-License-Identifier: Apache-2.0

//! A Cargo lock as `cargo xtask fold merge --kind locks` takes each side of
//! one (decision 0252): read with the workspace's reader of a lock, every
//! dependency resolved to its package. Whoever made the branch wrote it.
//! Whatever it is, it is taken or refused; a lock taken is written as
//! Cargo writes it and taken again as the same packages; merged with itself
//! on every side it is itself; and merged with nothing as the base and on
//! our side it is theirs.
//!
//! Checksums: none.

use atomos_ci::fold::locks::{Lock, merged, read, written};

/// One run: the input taken, written, taken again and merged.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(lock) = read(text) else {
        return;
    };
    let again = read(&written(&lock)).expect("what is written is read");
    assert_eq!(again.packages, lock.packages, "written and read again");
    let itself = merged(&lock, &lock, &lock).expect("a lock merged with itself");
    assert_eq!(itself.packages, lock.packages);
    let empty = Lock {
        head: lock.head.clone(),
        packages: std::collections::BTreeMap::new(),
    };
    let taken = merged(&empty, &empty, &lock).expect("theirs taken whole");
    assert_eq!(taken.packages, lock.packages);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
