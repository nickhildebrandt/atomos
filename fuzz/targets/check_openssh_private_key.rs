// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-251. Technique: fuzz. Oracle: invariant.
//!
//! What the signer beside a build reads of a private key it finds in the
//! machine's keys directory (§7: every parser boundary; decision 0013): an
//! OpenSSH private key file, armoured, `openssh-key-v1` its magic, whose
//! public half is an Ed25519 key's -- any other file, and a key of another
//! type, refused as no key the build uses. The keys directory is the
//! operator's, and anything may lie in it.
//!
//! What reads is the key's public half as `authorized_keys` takes it: an
//! Ed25519 key's line.
//!
//! Checksums: none.

use atomos_build_signer::ssh::public_half;

/// One run: read the input as a private key file kept under a name.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(line) = public_half("fuzz", text) {
        assert!(line.starts_with("ssh-ed25519 "), "{line}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
