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
//! Ed25519 key's line. The same file read whole, as the SSH host key
//! agent's main process reads the host key the keyring gives it (the
//! coordinator's ruling on speed-r15 D-1 (a), 2026-12-31): a key read
//! whole is one whose fields agree, whose public half is the one its line
//! names, and which, written again, reads back as the same key.
//!
//! Checksums: none: the private section's two check numbers, held equal
//! where the key is read whole, are random words and no code of its bytes,
//! which a mutated input keeps equal or not alike.

use atomos_build_signer::ssh::public_half;
use atomos_cryptography::ssh::key_file::{ed25519_of, public_line, written};

/// One run: read the input as a private key file kept under a name, and
/// read whole.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let named = public_half("fuzz", text);
    if let Ok(line) = &named {
        assert!(line.starts_with("ssh-ed25519 "), "{line}");
    }
    let Ok(key) = ed25519_of(text) else {
        return;
    };
    let line = public_line(&key.public, "");
    let named = named.expect("a key read whole names its public half");
    assert!(
        named == line || named.starts_with(&format!("{line} ")),
        "a key read whole whose public line {named:?} is not its own {line:?}"
    );
    let again = written(key.seed.expose_secret(), &key.public, "", [0; 4]).expect("written");
    let back = ed25519_of(again.expose_secret()).expect("a key written reads back");
    assert_eq!(back.seed.expose_secret(), key.seed.expose_secret());
    assert_eq!(back.public, key.public);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
