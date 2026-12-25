// SPDX-License-Identifier: Apache-2.0

//! What the writer's unit read of the boot and the TPM's clock for the
//! velocity brake, as the writer reads it (decision 0097, §7: every parser
//! boundary). Whatever the bytes are, the reader refuses them or reads a
//! boot's identifier and, where they say one, the TPM's clock -- never a
//! crash -- and a reading taken with it, written as the ledger writes it,
//! reads back the same.
//!
//! Checksums: none.

use atomos_brake::clock::{Reading, read};

/// One run: read what the unit left, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(sensed) = read(text) {
        for synchronised in [false, true] {
            let reading = Reading::taken(1_797_163_200_000, 3_600_000, synchronised, Some(&sensed));
            let written = reading.written();
            let fields: Vec<&str> = written.split(' ').collect();
            assert_eq!(fields.len(), 4);
            assert_eq!(
                Reading::of_fields([fields[0], fields[1], fields[2], fields[3]]),
                Some(reading)
            );
        }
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
        eprintln!("read_brake_clock: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
