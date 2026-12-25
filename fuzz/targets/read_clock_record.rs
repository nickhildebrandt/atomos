// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-178. Technique: fuzz. Oracle: relation.
//!
//! A line of the journal as the journal's retention reads it for the
//! steerer's record of the clock (decision 0295): any bytes read as a step
//! or a state, or as no record; a record read written as the very line it
//! was read from, which reads as itself again.

/// One run: the bytes as the line.
fn exercise(data: &[u8]) {
    use atomos_time::record::{Record, SAID_AS};
    if let Ok(record) = Record::read(data) {
        let written = format!("{SAID_AS}{record}");
        assert_eq!(written.as_bytes(), data);
        assert_eq!(Record::read(written.as_bytes()), Ok(record));
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_clock_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
