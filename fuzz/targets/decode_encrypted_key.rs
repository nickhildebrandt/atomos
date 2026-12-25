// SPDX-License-Identifier: Apache-2.0

//! A private key kept under a passphrase as atomos reads one (§7: every
//! parser boundary; decision 0261): encrypted PKCS #8 in PEM -- the
//! administrator's key file -- through atomos-cryptography down to
//! OpenSSL's decoder in atomos-openssl's binding, which parses the key
//! file's PBES2 parameters (its key derivation, scrypt's or PBKDF2's, and
//! its cipher) and opens it under a fixed passphrase. What opens is said
//! back and written again in the clear, which must read as the same kind.
//!
//! The derivation's cost is the file's to name: the seeds name the least
//! (scrypt with N 16, PBKDF2 with one iteration), so that each runs within
//! the seeds' budget, and an input that names more costs AFL a hang, not a
//! finding.
//!
//! Checksums: none.

use atomos_cryptography::key;
use atomos_secret::SecretBox;

/// The passphrase every seed is kept under.
const PASSPHRASE: &str = "fuzz";

/// One run: the bytes as what was handed over.
fn exercise(data: &[u8]) {
    let Ok(written) = std::str::from_utf8(data) else {
        return;
    };
    let passphrase: SecretBox<str> = SecretBox::new(Box::from(PASSPHRASE));
    if let Ok(private) = key::PrivateKey::read_encrypted_pem(written, &passphrase) {
        let _ = private.kind();
        if let Ok(public) = private.public() {
            assert!(public.is_public_half_of(&private));
        }
        if let Ok(clear) = private.pem() {
            let again = key::PrivateKey::read_pem(clear.expose_secret().as_bytes())
                .expect("what was written reads");
            assert_eq!(again.kind(), private.kind());
        }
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
        eprintln!("decode_encrypted_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
