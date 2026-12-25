// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-178. Technique: fuzz. Oracle: relation.
//!
//! A field of the journal as the journal's retention reads it for the
//! steerer's record of the clock (decision 0295): the input's first line
//! names the catalogue's message the entry is an instance of, the rest is
//! its field's value -- any bytes read as a step or a status, or as no
//! record; a record read said as the very value it was read from, which
//! reads as itself again.
//!
//! Checksums: none.

/// One run: the bytes as a message's name and its field's value.
fn exercise(data: &[u8]) {
    use atomos_time::record::{KINDS, Record};
    let (name, value) = data
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or((data, &[][..]), |at| (&data[..at], &data[at + 1..]));
    for (message, _) in KINDS {
        let read = Record::read(message, value);
        if message.name.as_bytes() != name {
            continue;
        }
        if let Ok(record) = read {
            assert_eq!(record.value().as_bytes(), value);
            assert_eq!(record.message().id, message.id);
            assert_eq!(Record::read(message, record.value().as_bytes()), Ok(record));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
