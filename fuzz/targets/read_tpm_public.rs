// SPDX-License-Identifier: Apache-2.0

//! A TPM's public area, `TPM2B_PUBLIC`, as the hardware test harness reads
//! the machine's endorsement and storage root keys for its privacy check
//! (§7: every parser boundary; decision 0263's capture): read to the key's
//! unique part or refused, never a panic; what reads is shorter than the
//! area, by its size's two bytes at least.
//!
//! Checksums: none.

use atomos_hardware_harness::capture::tpm::command::read;

/// One run: read the input as a public area.
fn exercise(data: &[u8]) {
    let Ok(unique) = read(data) else {
        return;
    };
    assert!(unique.len() + 2 <= data.len());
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
        eprintln!("read_tpm_public: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
