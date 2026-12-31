// SPDX-License-Identifier: Apache-2.0

//! What the test harness judges of the stops in the journal a machine
//! under test hands out, journald's export format as `ForwardToSocket=`
//! writes it (§7: every parser boundary), and the entries it reads of it --
//! no parser in rule 17's sense, since every input has a meaning
//! (C-NAMES-2): each entry's fields, text and binary, an entry cut short by
//! a stop kept whole up to its cut, by which `atomos_testkit_machines::evidence`
//! keeps a failed test's journals and `atomos_testkit_machines::stops` judges a
//! machine's stops.
//!
//! The input is the journal's bytes, as the machine wrote them onto its
//! port. Nothing panics. The entries read, written again in the format,
//! read as themselves: a reading keeps every byte of each field it reads.
//! Every stop judged is of a boot an entry names, and ends in a final
//! target, or in one unsaid where its entry was not handed over.
//!
//! Checksums: none.

use atomos_journal_export::{Exported, forwarded};
use atomos_testkit_machines::stops::{FINAL_TARGETS, UNSAID_TARGET, stops};

/// `entries` in journald's export format, each field as it was written.
fn written(entries: &[Exported]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        for field in &entry.fields {
            out.extend_from_slice(&field.name);
            if field.binary {
                out.push(b'\n');
                let length = u64::try_from(field.value.len()).expect("a length in 64 bits");
                out.extend_from_slice(&length.to_le_bytes());
            } else {
                out.push(b'=');
            }
            out.extend_from_slice(&field.value);
            out.push(b'\n');
        }
        out.push(b'\n');
    }
    out
}

/// One run: read the input's entries, write them again and read them back,
/// and judge its stops.
fn exercise(data: &[u8]) {
    let read = forwarded(data);
    assert_eq!(forwarded(&written(&read)), read, "written again");
    for stop in stops(data) {
        assert!(
            read.iter()
                .any(|entry| entry.text("_BOOT_ID") == Some(stop.boot.as_str())),
            "{stop:?} of a boot no entry names"
        );
        assert!(
            FINAL_TARGETS.contains(&stop.target.as_str()) || stop.target == UNSAID_TARGET,
            "{stop:?}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
