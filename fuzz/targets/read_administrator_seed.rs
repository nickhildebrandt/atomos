// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CRYPTO-152. Technique: fuzz. Oracle: invariant.
//! An administrator's seed file as atomos reads it before any key is
//! derived (decision 0452; §7: every parser boundary): its first line, the
//! Argon2id cost and salt -- the cost held to the floor and the ceiling
//! before any derivation runs -- and the sealed seed, within the file's
//! bound. Whatever the bytes are, the reader refuses them or reads them,
//! never panics; a file it reads is written back as the very same text, as
//! it takes only what its writer writes. What comes after -- Argon2id at
//! 128 MiB and the seal's tag -- is not run here: a fuzzer holds no
//! passphrase and cannot pay a derivation millions of times an hour.
//!
//! Checksums: none: the reader checks no tag; the seal's AES-256-GCM-SIV
//! tag is checked by `Sealed::open`, under the passphrase, and held by the
//! property tests of `atomos_vault::administrator::seed`.

use atomos_vault::administrator::seed::{LONGEST, Sealed};

/// One run: the bytes as a seed file.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(sealed) = Sealed::read(text) else {
        return;
    };
    assert!(text.len() <= LONGEST);
    assert_eq!(sealed.to_string(), text);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
