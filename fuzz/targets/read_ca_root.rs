// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-139, C-FORMATS-2. Technique: fuzz. Oracle: relation.
//!
//! The internal CA's root as the keyring reads it from the vault's entry
//! `ca_root` when the vault opens, and the command line when it issues a
//! machine's certificate from it (Q-134, Q-201; decision 0012): the domain
//! on a line of its own, the root's certificate and its key, PKCS #8, both
//! in PEM -- `atomos_vault::authority::Root::read`. Whoever holds the
//! project's vault writes the entry. The reading ends in the root or in an
//! error, never a panic. A root read is written by `Root::entry`, and that
//! entry reads back as the same domain and certificate and is written again
//! as the same bytes -- the vault's own relation (`tests/authority.rs`'s
//! property), not the input's bytes: the reader takes text after the key,
//! and a key in any PKCS #8 encoding OpenSSL reads, which it writes in its
//! own.
//!
//! The way to a root read needs a private key and the certificate it
//! certifies, which the corpus may not hold (the secrets stage would find
//! the key) and the fuzzer does not make: its seeds -- an entry of a
//! certificate alone, one of its domain alone, an entry of one line,
//! nothing, and bytes that are no text -- reach the refusals, and the
//! property in `crates/atomos-vault/tests/authority.rs` proves the round
//! trip over generated roots.
//!
//! Checksums: none.

use atomos_vault::authority::Root;

/// One run: the bytes as the vault's entry.
fn exercise(data: &[u8]) {
    let Ok(root) = Root::read(data) else {
        return;
    };
    let first = root.entry();
    let first = first
        .as_ref()
        .ok()
        .map(|entry| entry.expose_secret().as_slice());
    let again = first.and_then(|bytes| Root::read(bytes).ok());
    assert_eq!(
        again.as_ref().map(Root::domain),
        Some(root.domain()),
        "a root written reads back with its domain"
    );
    assert_eq!(
        again.as_ref().and_then(|again| again.certificate().ok()),
        root.certificate().ok(),
        "a root written reads back with its certificate"
    );
    let second = again.as_ref().and_then(|again| again.entry().ok());
    assert_eq!(
        second
            .as_ref()
            .map(|entry| entry.expose_secret().as_slice()),
        first,
        "a root written, read and written again is the same entry"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
