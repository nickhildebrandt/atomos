// SPDX-License-Identifier: Apache-2.0

//! The image's secret bundle as atomos Setup reads it from a medium anyone
//! may have written (roadmap M8.14, §7: every parser boundary), and its
//! contents as the bundle's seal opens them: whatever the bytes are, each
//! reader refuses them or reads them -- never a crash -- a bundle read
//! names one to sixty-four recipients and opens for no key it was not
//! written to, refused as no recipient's or as changed; and contents read,
//! written again, are the very bytes they were read from, as contents have
//! one writing.
//!
//! Its seeds are a bundle of one recipient, one cut short after its first
//! lines, and contents carrying the register's checkpoint, a grant and a
//! lock (the register's own seeds) and a disk named to be erased. Its input
//! comes from: whoever wrote the installation medium, or had it in hand:
//! anyone, until the seal and the writer's signature are checked.
//!
//! Checksums: none: its layers are the AEAD tags of the bundle's seal
//! (AES-256-GCM-SIV) and of each wrap, codes under a key no input holds,
//! so the contents' reader behind them is driven directly
//! (`Contents::read`).

use atomos_cryptography::hpke::PrivateKey;
use atomos_secret_bundle::{Contents, RECIPIENTS, Unopened};

/// One run: read the input as a bundle, and as a bundle's contents.
fn exercise(data: &[u8]) {
    if let Ok(read) = atomos_secret_bundle::read(data) {
        assert!((1..=RECIPIENTS).contains(&read.recipients()));
        // Derived in each run, not once before them: a key pair is held in
        // secret memory, which a process AFL's fork server forks does not
        // inherit -- a key made before the fork is no memory in the child.
        let holder = PrivateKey::derive(&atomos_secret::bytes(&[1; 32])).expect("a key pair");
        assert!(matches!(
            read.open((read.project(), read.machine()), &holder, &[]),
            Err(Unopened::Recipient { .. } | Unopened::Changed)
        ));
    }
    if let Ok(contents) = Contents::read("office", data) {
        assert_eq!(contents.plain().expose_secret(), data);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
