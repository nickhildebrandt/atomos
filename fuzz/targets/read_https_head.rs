// SPDX-License-Identifier: Apache-2.0

//! What the test daemon's TLS checker reads of the server it asks (§7:
//! every parser boundary; M0.17): the head of an HTTP answer. The server is
//! the one under test, and may send anything; the reading ends in a head or
//! in an error.
//!
//! Checksums: none.

use atomos_testd::head;

/// One run: the bytes as what was read of the answer.
fn exercise(data: &[u8]) {
    let _ = head::read(data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
