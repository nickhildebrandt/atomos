// SPDX-License-Identifier: GPL-3.0-or-later

//! A mark of the Archive Manager's register, as the next start reads it to
//! sweep what a killed process left half-written
//! (`atomos-archive-manager-model`): every absolute path between two NULs,
//! in order -- an entry a full disk cut short a name of its own, the bytes
//! after the last NUL and every relative run not read.
//!
//! Every folder read is absolute and holds no NUL; its entries written
//! again, in order, read back as the same folders.
//!
//! Checksums: none.

use atomos_archive_manager_model::register::{mark_entry, mark_folders};

/// One run: the input read as a mark.
fn exercise(data: &[u8]) {
    let folders = mark_folders(data);
    let mut written = Vec::new();
    for folder in &folders {
        assert!(folder.is_absolute());
        written.extend(mark_entry(folder).expect("a folder read is written"));
    }
    assert_eq!(mark_folders(&written), folders);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
