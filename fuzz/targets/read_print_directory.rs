// SPDX-License-Identifier: Apache-2.0

//! The runtime data the print service is handed (§7: every parser
//! boundary; Q-366, Q-487, decision 0249): the device directory's printers
//! and the print rights, the first byte choosing which. The reading ends
//! in the file's entries or a refusal of its line; every printer read has
//! a name of its form and an `ipps` URI the IPP client reads again, one
//! default at most, and no name or address twice.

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
    assert!(entries.iter().filter(|entry| entry.default).count() <= 1);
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
        eprintln!("read_print_directory: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
