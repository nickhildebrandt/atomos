// SPDX-License-Identifier: Apache-2.0

//! A composite public key as atomos reads one (§7: every parser boundary;
//! roadmap M4.16): RFC 10073's SubjectPublicKeyInfo of
//! `COMPSIG-MLDSA87-ECDSA-P384-SHA512` in DER, in its file form -- one PEM
//! block, `release-key.pem`, read by OpenSSL's PEM reader in
//! atomos-openssl's binding -- and in its text form, the DER's base64 a
//! YAML file holds; the key's halves down to OpenSSL's ML-DSA-87 and P-384
//! decoders. What reads is written again in each form, which must read as
//! the same key, and its fingerprint is the SHA-512 of its DER.

use atomos_cryptography::signature::{PUBLIC_KEY_INFO_LEN, PublicKey};

/// The same key, written in each form and read back.
fn round_trip(key: &PublicKey) {
    let der = key.to_der();
    assert_eq!(der.len(), PUBLIC_KEY_INFO_LEN);
    assert_eq!(&PublicKey::read(&der).expect("its DER reads"), key);
    let pem = key.to_pem().expect("a key read is written");
    assert_eq!(
        &PublicKey::read_pem(pem.as_bytes()).expect("its PEM reads"),
        key
    );
    assert_eq!(
        &PublicKey::read_text(&key.to_text()).expect("its text reads"),
        key
    );
    assert_eq!(
        &PublicKey::from_bytes(&key.to_bytes()).expect("its bytes read"),
        key
    );
    assert_eq!(key.fingerprint().to_string().len(), 128);
}

/// One run: the bytes as each form of a key.
fn exercise(data: &[u8]) {
    if let Ok(key) = PublicKey::read(data) {
        assert_eq!(key.to_der(), data);
        round_trip(&key);
    }
    if let Ok(key) = PublicKey::read_pem(data) {
        round_trip(&key);
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(key) = PublicKey::read_text(text)
    {
        assert_eq!(key.to_text(), text);
        round_trip(&key);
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
        eprintln!("read_composite_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
