// SPDX-License-Identifier: Apache-2.0

//! The runtime data the print service is handed (§7: every parser
//! boundary; Q-366, Q-487, decision 0249): the device directory's printers
//! and the print rights, the first byte choosing which. The reading ends
//! in the file's entries or a refusal of its line; every printer read has
//! a name and a UUID of their forms, one default at most, and no name or
//! UUID twice.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_ipp::client::Uri;
use atomos_printd::directory::{self, Transport};
use atomos_printd_interface::MOST_PRINTERS;

/// One run: the bytes as a file of the directory.
fn exercise(data: &[u8]) {
    let Some((choice, text)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    if choice % 2 == 1 {
        if let Ok(rights) = directory::Rights::read(text) {
            assert!(!rights.may_print("", ""), "no right is an empty name's");
        }
        return;
    }
    let Ok(printers) = directory::Printers::read(text) else {
        return;
    };
    let entries = printers.entries();
    assert!(entries.len() <= MOST_PRINTERS);
    let names: BTreeSet<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    let uuids: BTreeSet<&str> = entries.iter().map(|entry| entry.uuid.as_str()).collect();
    assert_eq!(names.len(), entries.len(), "no name twice");
    assert_eq!(uuids.len(), entries.len(), "no UUID twice");
    assert!(entries.iter().filter(|entry| entry.default).count() <= 1);
    for entry in entries {
        assert!(directory::is_name(&entry.name) && directory::is_uuid(&entry.uuid));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
