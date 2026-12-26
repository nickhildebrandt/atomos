// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TEST-847. Technique: fuzz. Oracle: invariant.
//! What the test daemon's SSH auditor reads of the server it asks (§7:
//! every parser boundary): the server's identification and its first
//! packet, `SSH_MSG_KEXINIT`, read through SSH's wire encoding. The server
//! is the one under test, and may send anything; the reading ends in its
//! offer or in why it was not heard, within the RFC's bounds.

use atomos_testd::kexinit;

/// One run: the bytes as what the server said.
fn exercise(data: &[u8]) {
    let _ = kexinit::read(&mut std::io::BufReader::new(data));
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
        eprintln!("read_ssh_offer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
