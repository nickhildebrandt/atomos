// SPDX-License-Identifier: Apache-2.0

//! What the scan service reads of a scanner on the network (SC-6, decision
//! 0224): its `ScannerStatus`, read before and during every job. The
//! scanner may send anything; the reading ends in a status or in a
//! refusal.
//!
//! Checksums: none.

use atomos_escl::status;

/// One run: the bytes as the document the scanner answered.
fn exercise(data: &[u8]) {
    let _ = status::read(data);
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
        eprintln!("read_escl_status: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
