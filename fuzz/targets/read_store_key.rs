// SPDX-License-Identifier: Apache-2.0

//! A person's store key as the login daemon reads it before the TPM or a
//! password is asked (§7: every parser boundary; decision 0316 point 4):
//! its first line, the two halves of its TPM object in base64, each a
//! length of two bytes and as many bytes, and the one passphrase-sealed key
//! record after them, through `atomos_tpm::person`, for each purpose a
//! person's key is sealed for. It lies on the disk of the machine, and
//! whoever held the disk wrote it. What reads is written again as the
//! bytes it came from, and read back as itself; and no text reads for two
//! purposes.
//!
//! Verifies: REQ-SECRETS-79. Technique: fuzz, property. Oracle: relation.
//!
//! Checksums: none: the TPM checks its object's integrity as it loads it,
//! and the record's tag is checked only by opening it.

use atomos_tpm::person::{Kept, Purpose};

/// One run: the bytes as a store key's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut read = 0;
    for purpose in Purpose::ALL {
        if let Ok(kept) = Kept::read(text, purpose) {
            read += 1;
            assert_eq!(kept.purpose(), purpose);
            assert_eq!(kept.written(), text, "written as it was read");
            assert_eq!(Kept::read(&kept.written(), purpose).as_ref(), Ok(&kept));
        }
    }
    assert!(read <= 1, "a text read for two purposes");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
