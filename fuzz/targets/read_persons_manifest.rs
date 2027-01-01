// SPDX-License-Identifier: Apache-2.0

//! The persons' records' manifest as the login daemon reads it before any
//! record is taken (§7: every parser boundary; decision 0316 point 4 as
//! amended 2026-12-31, REQ-VAULT-363), through
//! `atomos_tpm::person::Manifest::read` under a key of the fuzzer's own:
//! the MAC checked first, then the count its anchor was asked to reach and
//! each record's one or two states. It lies on the machine's disk beside
//! the records, and whoever held the disk wrote it. What reads is written
//! again under the key as the text it came from, and read back as itself;
//! and nothing reads that is longer than the largest the daemon reads.
//!
//! Verifies: REQ-VAULT-363. Technique: fuzz, property. Oracle: relation.
//!
//! Checksums: none: its MAC is HMAC-SHA-256 under the records' key, a code
//! under a key, no checksum.

use atomos_secret::{KEY, SecretBox};
use atomos_tpm::person::Manifest;

/// One run: the bytes as a manifest's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let key = SecretBox::new(Box::new([0x4d; KEY]));
    if let Ok(manifest) = Manifest::read(text, &key) {
        let written = manifest.written(&key).expect("written");
        assert_eq!(written, text, "written as it was read");
        assert_eq!(Manifest::read(&written, &key).ok(), Some(manifest));
        assert!(text.len() <= Manifest::LARGEST, "read beyond the largest");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
