// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TEST-847. Technique: fuzz. Oracle: invariant.
//! What the test daemon's SSH auditor reads of the server it asks (§7:
//! every parser boundary): the server's identification and its first
//! packet, `SSH_MSG_KEXINIT`, read through SSH's wire encoding. The server
//! is the one under test, and may send anything; the reading ends in its
//! offer or in why it was not heard, within the RFC's bounds.
//!
//! Checksums: none.

use atomos_testd::kexinit;

/// One run: the bytes as what the server said.
fn exercise(data: &[u8]) {
    let _ = kexinit::read(&mut std::io::BufReader::new(data));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
