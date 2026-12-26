// SPDX-License-Identifier: Apache-2.0

//! A dependency file cargo writes beside a test program (rustc's
//! `--emit=dep-info`, `<target>: <file> ...`) as the CI's driver reads it
//! for what the program is compiled from (`atomos_ci::verdict::base`): any
//! text is read, the same each time, and every file read lies below the
//! root, said from it with its `.` and `..` resolved, and is a name of the
//! rule's one line.
//!
//! Checksums: none.

use std::path::Path;

use atomos_ci::verdict::base::dependencies;

/// One run: the input read as a dependency file of the root `/w`.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let root = Path::new("/w");
    let read = dependencies(&text, root);
    for file in &read {
        assert!(!file.is_empty(), "a file, never the root itself");
        assert!(!file.starts_with('/'), "a file said from the root");
        assert!(!file.contains('\n'), "a file of the rule's one line");
        assert!(
            Path::new(file)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_))),
            "a file named in its own words, no `.` or `..` left"
        );
    }
    assert_eq!(dependencies(&text, root), read, "read the same again");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
