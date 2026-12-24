// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner's draft index, read by
//! `atomos-document-scanner-model`'s `draft::read` (§7: every parser
//! boundary; rulebook R22.13): the person's to read and anyone's to write,
//! read back at every start. What is checked, beside no panic: an index
//! that reads is written again and reads back as the same pages, and
//! every page's file is a page's file of a draft -- no path.
//!
//! Checksums: none.

use atomos_document_scanner_model::draft;

/// One run: the input is the index.
fn exercise(data: &[u8]) {
    let Ok(entries) = draft::read(data) else {
        return;
    };
    assert!(entries.len() <= draft::MOST_PAGES, "at most the most pages");
    for entry in &entries {
        assert!(
            draft::is_page_file(&entry.file),
            "no path: {:?}",
            entry.file
        );
    }
    let written = draft::write(&entries);
    assert_eq!(
        draft::read(written.as_bytes()),
        Ok(entries),
        "the index written reads back as itself"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
