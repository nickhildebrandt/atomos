// SPDX-License-Identifier: Apache-2.0

//! What the test daemon's prober reads off a network's wire on a packet socket
//! (§7: every parser boundary): a TCP segment inside its IPv4 packet, the
//! headers and the lengths each says. Anybody on the wire may send it; the
//! reading ends in a segment or in an error.
//!
//! Checksums: none: the IPv4 and TCP checksums are not held to on reading.

use atomos_testd::segment;

/// One run: the bytes as what a packet socket handed over.
fn exercise(data: &[u8]) {
    let _ = segment::read(data);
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
        eprintln!("read_tcp_segment: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
