// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-178. Technique: fuzz. Oracle: relation.
//!
//! A line of the journal as the journal's retention reads it for the
//! steerer's record of the clock (decision 0295): any bytes read as a step
//! or a state, or as no record; a record read written as the very line it
//! was read from, which reads as itself again.
//!
//! Checksums: none.

/// One run: the bytes as the line.
fn exercise(data: &[u8]) {
    use atomos_time::record::{Record, SAID_AS};
    if let Ok(record) = Record::read(data) {
        let written = format!("{SAID_AS}{record}");
        assert_eq!(written.as_bytes(), data);
        assert_eq!(Record::read(written.as_bytes()), Ok(record));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
