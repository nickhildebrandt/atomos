// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-6, REQ-BACKUP-7. Technique: syntax. Oracle: relation.
//!
//! The backup's list (Q-454), as an endpoint answers `list`: a machine's,
//! which the hub's pull reads, or the hub's, which a machine's fetch reads
//! -- the first byte's parity says whose, odd a machine's (`M`) and even the
//! hub's (`H`) (section 7: every parser boundary). Read or refused, never a
//! panic; a list read written again as the very text it was read from, and
//! read back as itself, each line as its own line; a bookmark only in a
//! machine's.
//!
//! Checksums: none.

use atomos_config::schema::backup::{List, Listed, Sender};

/// One run: the rest of the input read as the list the first byte's sender
/// answers.
fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let sender = if first % 2 == 1 {
        Sender::Machine
    } else {
        Sender::Hub
    };
    let text = String::from_utf8_lossy(rest);
    match List::read(&text, sender) {
        Ok(list) => {
            let written = list.text();
            assert_eq!(written, text, "a list is written as it was read");
            for listed in &list.entries {
                assert_eq!(Listed::read(&listed.line()).as_ref(), Ok(listed));
                assert!(sender == Sender::Machine || matches!(listed, Listed::Snapshot { .. }));
            }
            assert_eq!(List::read(&written, sender), Ok(list));
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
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
        eprintln!("read_backup_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
