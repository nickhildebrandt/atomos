// SPDX-License-Identifier: Apache-2.0

//! What every party of IPP reads of another (§7: every parser boundary;
//! decision 0249): a message -- a printer's answer, which the client
//! reads, and a client's request, which the print service will read --
//! its values held to their types and the reader's bounds. The reading
//! ends in a message or in an error, and a message read, written again,
//! reads back as itself.
//!
//! Checksums: none.

use atomos_ipp::message;

/// One run: the bytes as a message that arrived.
fn exercise(data: &[u8]) {
    let Ok(read) = message::read(data) else {
        return;
    };
    assert_eq!(
        read.bytes().and_then(|written| message::read(&written)),
        Ok(read),
        "a message read, written again, reads back as itself"
    );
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
        eprintln!("read_ipp_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
