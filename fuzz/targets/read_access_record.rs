// SPDX-License-Identifier: Apache-2.0

//! An access record (decision 0297 point 6; permissionseverywhere section
//! 7), as a reader of the journal reads one: the input's lines its fields,
//! `NAME=value`, among them journald's trusted ones. What reads is a
//! record the mediator wrote, and its entry, written again, reads back as
//! itself.
//!
//! Checksums: none.

use atomos_access::record::{LONGEST, Mediator, read};
use atomos_journal::Journal;
use atomos_journal::entry::Entry;
use atomos_journal::message::access::ACCESS_DECISION;

/// The mediator whose records count.
const AUTHORITY: Mediator<'static> = Mediator {
    unit: "atomos-authority.service",
    uid: 990,
};

/// The journal the record is said to again: its entries as journald's
/// native protocol takes them.
struct Heard(Vec<Vec<u8>>);

impl Journal for Heard {
    fn record(&mut self, entry: &Entry<'_>) {
        self.0.push(entry.native("atomos-authority"));
    }
}

/// The input's lines as fields: a name and its value, apart by the first
/// `=`; a line without one, or whose name is no UTF-8, is passed over.
fn fields(data: &[u8]) -> Vec<(&str, &[u8])> {
    data.split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let at = line.iter().position(|byte| *byte == b'=')?;
            Some((std::str::from_utf8(&line[..at]).ok()?, &line[at + 1..]))
        })
        .collect()
}

/// One run: read the input as an entry of the journal.
fn exercise(data: &[u8]) {
    let entry = fields(data);
    let Ok(record) = read(&entry, &[AUTHORITY]) else {
        return;
    };
    // Written again: an entry of the record's kind, each field within its
    // bound whatever the input's length.
    let mut heard = Heard(Vec::new());
    record.say(&mut heard);
    let [written] = <[_; 1]>::try_from(heard.0).expect("one entry");
    let identity = format!("\nMESSAGE_ID={}\n", ACCESS_DECISION.id());
    assert!(written.starts_with(b"SYSLOG_IDENTIFIER=atomos-authority\nPRIORITY="));
    assert!(
        written
            .windows(identity.len())
            .any(|window| window == identity.as_bytes())
    );
    let bound = 2 * (LONGEST + 64) + 8 * (LONGEST + 64);
    assert!(written.len() <= bound, "{} bytes", written.len());
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
