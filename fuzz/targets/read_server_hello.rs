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
        eprintln!("read_server_hello: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
