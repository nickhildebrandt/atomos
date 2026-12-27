// SPDX-License-Identifier: Apache-2.0

//! An HPKE public key and an encapsulated key of the suite MLKEM1024-P384
//! as atomos reads them (§7: every parser boundary; roadmap M4.92): 1665
//! bytes, ML-KEM-1024's encapsulation key -- its coefficients checked down
//! to OpenSSL's decoder in atomos-openssl's binding -- or its ciphertext,
//! then a P-384 point in SEC 1's uncompressed form, which OpenSSL finds on
//! the curve. A public key that reads is one a sender can wrap to: a
//! shared secret is encapsulated to it, the encapsulated key reads again,
//! and a message sealed under the sender's context is its length and a
//! tag.
//!
//! Checksums: none: a key holds no checksum, and a message sealed to it
//! is AES-256-GCM's tag, a code under a key, no checksum.

use atomos_cryptography::hpke::{EncapsulatedKey, PublicKey, SenderContext, TAG};

/// One run: the bytes as each kind of key.
fn exercise(data: &[u8]) {
    if let Ok(key) = PublicKey::read(data) {
        let (encapsulated, mut context) =
            SenderContext::new(&key, b"info").expect("a key that reads is wrapped to");
        EncapsulatedKey::read(encapsulated.bytes()).expect("an encapsulated key reads again");
        let sealed = context.seal(b"aad", data).expect("sealed");
        assert_eq!(sealed.len(), data.len() + TAG);
    }
    if let Ok(key) = EncapsulatedKey::read(data) {
        assert_eq!(key.bytes(), data);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
