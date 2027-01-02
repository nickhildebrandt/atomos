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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
