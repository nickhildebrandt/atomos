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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
