// SPDX-License-Identifier: Apache-2.0

//! A key as atomos reads one (§7: every parser boundary; decision 0261):
//! a private key in PKCS #8 or a traditional form, PEM -- a Secure Boot db
//! key, the PCR policy's, the internal CA's in the vault -- and a public
//! key, SubjectPublicKeyInfo in PEM, through atomos-cryptography down to
//! OpenSSL's decoders in atomos-openssl's binding. What reads is said back
//! and written again, which must read as the same key.
//!
//! Checksums: none.

use atomos_cryptography::key;

/// One run: the bytes as what was handed over.
fn exercise(data: &[u8]) {
    if let Ok(private) = key::PrivateKey::read_pem(data) {
        let _ = private.kind();
        if let Ok(public) = private.public() {
            assert!(public.is_public_half_of(&private));
        }
        if let Ok(written) = private.pem() {
            let again = key::PrivateKey::read_pem(written.expose_secret().as_bytes())
                .expect("what was written reads");
            assert_eq!(again.kind(), private.kind());
        }
    }
    if let Ok(public) = key::PublicKey::read_pem(data) {
        let _ = public.kind();
        let _ = public.bits();
        let _ = public.rsa_components();
        let _ = public.raw();
        let written = public.pem().expect("a public key read is written");
        let again = key::PublicKey::read_pem(written.as_bytes()).expect("what was written reads");
        assert_eq!(
            again.der().expect("its DER"),
            public.der().expect("its DER")
        );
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
        eprintln!("decode_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
