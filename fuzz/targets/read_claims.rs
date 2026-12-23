// SPDX-License-Identifier: Apache-2.0

//! The claims file the build lays into an image, read as the test daemon and
//! `atomos test` read it (§7: every parser boundary): each line a claim or an
//! error that names its line, never a panic; each claim written back as the
//! build writes it and read again as itself.
//!
//! Checksums: none.

use atomos_test_world::claim;

/// One run: the bytes read as a claims file, each claim written back and read
/// again as itself, and as many claims and errors as lines that hold anything.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (claims, unreadable) = claim::read(&text);
    let holding = text.split('\n').filter(|line| !line.trim().is_empty());
    assert_eq!(claims.len() + unreadable.len(), holding.count());
    for read in claims {
        let line = claim::written(&read.id, read.level, &read.origin, &read.check);
        let (again, none) = claim::read(&line);
        assert!(none.is_empty(), "{line:?}: {none:?}");
        assert_eq!(again, [read]);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
