// SPDX-License-Identifier: Apache-2.0

//! A person's record and the machine's naming key as the login daemon
//! reads them before the TPM or a password is asked (§7: every parser
//! boundary; decision 0316 point 4, D-20261230-0108-4), through
//! `atomos_tpm::person`: the record's first line, the line that names the
//! password's wrap, the two halves of its TPM object in base64, each a
//! length of two bytes and as many bytes, and the one passphrase-sealed key
//! record after them, and nothing after that; the naming key's first line
//! and its object's two halves. Both lie on the disk of the machine, and
//! whoever held the disk wrote them. What reads is written again as the
//! bytes it came from, and read back as itself; and no text reads as both.
//!
//! Verifies: REQ-SECRETS-79. Technique: fuzz, property. Oracle: relation.
//!
//! Checksums: none: the TPM checks its object's integrity as it loads it,
//! and the record's tag is checked only by opening it.

use atomos_tpm::person::{Kept, Names};

/// One run: the bytes as a record's text, and as the naming key's.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let record = Kept::read(text);
    if let Ok(kept) = &record {
        assert_eq!(kept.written(), text, "written as it was read");
        assert_eq!(Kept::read(&kept.written()).as_ref(), Ok(kept));
    }
    let names = Names::read(text);
    if let Ok(names) = &names {
        assert_eq!(names.written(), text, "written as it was read");
        assert_eq!(Names::read(&names.written()).as_ref(), Ok(names));
    }
    assert!(record.is_err() || names.is_err(), "a text read as both");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
