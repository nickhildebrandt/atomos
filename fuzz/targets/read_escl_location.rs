// SPDX-License-Identifier: Apache-2.0

//! What the scan service reads of a scanner on the network (SC-6, decision
//! 0224): the `Location` a new job is answered with, joined to the base
//! the job was posted to. The scanner may send any header; the reading
//! ends in the job's address on the base's origin or in a refusal.
//!
//! Checksums: none.

use atomos_escl::location;

/// The base a job is posted below: a scanner found on the network.
const BASE: &str = "http://192.0.2.7:8080/eSCL";

/// One run: the bytes as the header's value, as text where they are and
/// with each byte that is not replaced where they are not.
fn exercise(data: &[u8]) {
    let _ = location::read(BASE, &String::from_utf8_lossy(data));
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
        eprintln!("read_escl_location: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
