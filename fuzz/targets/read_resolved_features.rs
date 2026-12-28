// SPDX-License-Identifier: Apache-2.0

//! The resolved features, as `atomos-cargo` reads what cargo resolves into
//! the cache epochs (decision 0159's amendment of 2026-12-22;
//! CONTRIBUTING.md 7: every parser boundary -- a file the driver writes and
//! a person may edit by hand). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - what is read is written again by the one writer, which `cargo xtask
//!   feature regenerate` writes the file with, and reads as the same: no root, no
//!   row and no inputs are lost or made up;
//! - each root is said once, with a row at least, and no field is empty.
//!
//! Checksums: none.

use atomos_cargo::resolved;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(read) = resolved::read(&text) else {
        return;
    };
    assert_eq!(
        resolved::read(&text),
        Ok(read.clone()),
        "read twice, the same"
    );
    let again = read
        .written()
        .expect("what the reader takes, the writer writes");
    assert_eq!(
        resolved::read(&again),
        Ok(read.clone()),
        "written again as {again:?}, it reads the same"
    );
    for (at, (root, rows)) in read.roots.iter().enumerate() {
        assert!(
            read.roots[..at].iter().all(|(other, _)| other != root),
            "{root} said once"
        );
        assert!(!rows.is_empty(), "{root} has a row");
        for (package, features) in rows {
            assert!(
                !root.is_empty() && !package.is_empty() && !features.is_empty(),
                "{root}: {package:?} {features:?}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
