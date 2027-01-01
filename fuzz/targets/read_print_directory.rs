// SPDX-License-Identifier: Apache-2.0

//! The data the print service is handed (§7: every parser boundary;
//! Q-366, D-20261224-1340-2, decision 0249): the devices the build renders
//! of the configuration and the print rights, the first byte choosing
//! which. The reading ends in the file's entries or a refusal of its line;
//! every device read has a name of its form and an `ipps` URI the IPP
//! client reads again, and no name or address twice.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_ipp::client::Uri;
use atomos_printd::directory::{self, MOST_PRINTERS, Transport};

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
    let addresses: BTreeSet<String> = entries
        .iter()
        .map(|entry| match &entry.transport {
            Transport::Ipps(uri) => uri.https(),
        })
        .collect();
    assert_eq!(names.len(), entries.len(), "no name twice");
    assert_eq!(addresses.len(), entries.len(), "no address twice");
    for entry in entries {
        assert!(directory::is_name(&entry.name));
        let Transport::Ipps(uri) = &entry.transport;
        assert_eq!(
            Uri::read(uri.as_str()).ok().as_ref(),
            Some(uri),
            "the URI reads again"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
