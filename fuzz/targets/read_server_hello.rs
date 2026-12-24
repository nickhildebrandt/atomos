// SPDX-License-Identifier: Apache-2.0

//! What the test daemon's TLS checker reads of the server it asks (§7:
//! every parser boundary; decision 0066): the records a server sends before
//! its first encrypted one, and its hello in them, for the group it agreed
//! a key in. The server is the one under test, and may send anything; the
//! reading ends in a group, none, or an error.

use atomos_cryptography::tls;

/// One run: the bytes as what was heard of the server.
fn exercise(data: &[u8]) {
    let _ = tls::hello::read(data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
