// SPDX-License-Identifier: Apache-2.0

//! A journal in systemd's Journal Export Format, as its one reader
//! (`atomos_journal_export`, §7: every parser boundary) reads it in both
//! its forms -- what `journalctl --output=export` wrote of a machine, the
//! address first, and what journald forwarded, the address last: a QEMU
//! test's evidence and its stops, the tests' journals, a hardware row's
//! renderer -- as it reads a journal followed, entry by entry as it comes
//! (`atomos_journal_export::followed`: the hang test's), and as it reads a
//! datagram of journald's native protocol, framed alike. A machine's journal is cut wherever the machine stopped,
//! and the next start's entries follow the cut, so the input is whatever a
//! stop left: whatever it holds -- a binary field's length past its end, a
//! value its line's end does not follow, a line that says `__CURSOR=` or
//! `__MONOTONIC_TIMESTAMP=` in its text -- the reading never panics, and
//! every field it returns is a whole field of the input, as the format
//! frames it, an entry's fields one straight after another and each entry
//! after the one before, so that nothing is read past the input's end; an
//! entry holds a field; a datagram read as one entry
//! (`atomos_journal_export::native`) is that entry, every byte of it a
//! field's, and one that is not is refused with why. Its seeds are the
//! reader's tests' exports: a cut entry, a binary field, a field whose text
//! says `__CURSOR=`, a native datagram, an export whose entry's first field
//! stands earlier too, in what a cut skipped (which this target's own check
//! once took for the entry), and two forwarded journals of shutdownjudged's
//! (a boot's stop, a cut in a binary field).
//!
//! Checksums: none.

use atomos_journal_export::{Exported, Field, entries, forwarded};

/// `field` as the export format frames it, by its `binary`.
fn framed(field: &Field) -> Vec<u8> {
    let mut bytes = field.name.clone();
    if field.binary {
        bytes.push(b'\n');
        bytes.extend_from_slice(
            &u64::try_from(field.value.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
    } else {
        bytes.push(b'=');
    }
    bytes.extend_from_slice(&field.value);
    bytes.push(b'\n');
    bytes
}

/// Every field of `read` a whole field of `input`, as the format frames
/// it, its framed length the one the field says: an entry's fields stand
/// one straight after another -- the reader ends an entry wherever it
/// skips -- after the entry before it. An entry is looked for whole, since
/// its first field alone may stand earlier too, in what a cut skipped.
fn whole_fields_of(input: &[u8], read: &[Exported]) {
    let mut at = 0;
    for entry in read {
        assert!(!entry.fields.is_empty());
        let mut bytes = Vec::new();
        for field in &entry.fields {
            let framed = framed(field);
            assert_eq!(field.framed_length(), framed.len());
            bytes.extend_from_slice(&framed);
        }
        at += input[at..]
            .windows(bytes.len())
            .position(|window| window == bytes)
            .expect("an entry's fields, one after another, of the input")
            + bytes.len();
    }
}

/// One run: the input read in each form of the format, followed as it
/// comes, and as a native datagram.
fn exercise(data: &[u8]) {
    let read = entries(data);
    whole_fields_of(data, &read);
    let as_it_came: Vec<Exported> = atomos_journal_export::followed::entries(data).collect();
    whole_fields_of(data, &as_it_came);
    let journald_s = forwarded(data);
    whole_fields_of(data, &journald_s);
    // Written again as the format frames each field, what journald
    // forwarded reads as it was read.
    let written: Vec<u8> = journald_s
        .iter()
        .flat_map(|entry| entry.fields.iter().flat_map(framed).chain([b'\n']))
        .collect();
    assert_eq!(forwarded(&written), journald_s, "written again");
    for entry in &journald_s {
        let _ = (entry.since_the_boot(), entry.addressed_last());
    }
    match atomos_journal_export::native::read(data) {
        Ok(entry) => {
            assert_eq!(read, [entry.clone()]);
            assert_eq!(
                entry.fields.iter().map(Field::framed_length).sum::<usize>(),
                data.len()
            );
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
