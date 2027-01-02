// SPDX-License-Identifier: Apache-2.0

//! The one passphrase-sealed key record as atomos reads it before any key
//! is derived (§7: every parser boundary; decision 0074): its header --
//! Argon2id's name, version, cost and salt, as a PHC string writes them --
//! then the key sealed under it in base64 without its padding, through
//! `atomos_cryptography::password`. The vault's file carries one as its
//! second and third lines, and the login daemon keeps one per person and
//! machine (decision 0316 point 4); whoever holds the disk writes either.
//! What reads is written again as the bytes it came from, and read back as
//! itself; its header alone reads as the header it holds. The derivation
//! the header asks for is not run: a header that reads is all a fuzzer
//! needs to have reached, and its cost is the file's to name.
//!
//! Verifies: REQ-CRYPTO-280. Technique: fuzz, property. Oracle: relation.
//!
//! Checksums: none: the seal's tag is checked only by opening it, which
//! takes the key.

use atomos_cryptography::password::{Header, SealedKey};

/// One run: the bytes as a record's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(record) = SealedKey::read(text) {
        assert_eq!(record.written(), text, "written as it was read");
        assert_eq!(SealedKey::read(&record.written()).as_ref(), Ok(&record));
        let header = text.split('\n').next().unwrap_or_default();
        assert_eq!(Header::read(header).as_ref(), Ok(record.header()));
    }
    if let Ok(header) = Header::read(text) {
        assert_eq!(header.to_string(), text, "written as it was read");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
