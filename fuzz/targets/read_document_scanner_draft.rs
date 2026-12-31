// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner's draft record, read by
//! `atomos-document-scanner-model`'s `draft::read` (§7: every parser
//! boundary; rulebook R22.13): a part of its draft in the one store of
//! unsaved work, the person's to read and anyone's to write, read back at
//! every start. What is checked, beside no panic: a record that reads is
//! written again and reads back as the same pages, and names at most the
//! most pages.
//!
//! Checksums: none.

use atomos_document_scanner_model::draft;

/// One run: the input is the record.
fn exercise(data: &[u8]) {
    let Ok(entries) = draft::read(data) else {
        return;
    };
    assert!(entries.len() <= draft::MOST_PAGES, "at most the most pages");
    let written = draft::write(&entries);
    assert_eq!(
        draft::read(written.as_bytes()),
        Ok(entries),
        "the record written reads back as itself"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
