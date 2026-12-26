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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_hpke_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
