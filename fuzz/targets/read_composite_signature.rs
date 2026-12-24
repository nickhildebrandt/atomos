// SPDX-License-Identifier: Apache-2.0

//! A composite signature as atomos reads one (§7: every parser boundary;
//! roadmap M4.16): RFC 10073's `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, its
//! file form -- the bytes of a `.sig` file, and the same read to a bound --
//! and its text form, the base64 a YAML file holds; then verified under
//! every namespace against one key, down to OpenSSL's ML-DSA-87 verifier
//! and its DER reader of the ECDSA half in atomos-openssl's binding. What
//! reads is written again as itself, and nothing a run makes up verifies.

use std::sync::OnceLock;

use atomos_cryptography::signature::{
    Namespace, PublicKey, SIGNATURE_MAX, SIGNATURE_MIN, Signature, SigningKey,
};

/// The key every run verifies against: the one of a seed of twos.
fn key() -> &'static PublicKey {
    static KEY: OnceLock<PublicKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let seed = atomos_secret::SecretBox::new(Box::new([2; 32]));
        SigningKey::from_seed(&seed)
            .expect("the seed of twos makes a key")
            .public()
    })
}

/// The signature read, written again, and verified by nothing it was not
/// made for: the message the corpus's signature signs is not this one.
fn judge(signature: &Signature) {
    let bytes = signature.as_bytes();
    assert!((SIGNATURE_MIN..=SIGNATURE_MAX).contains(&bytes.len()));
    let text = signature.to_text();
    assert_eq!(
        Signature::read_text(&text)
            .expect("its text reads")
            .as_bytes(),
        bytes
    );
    for namespace in Namespace::ALL {
        assert!(!key().verify(namespace, b"not what was signed", bytes));
    }
}

/// One run: the bytes as a `.sig` file and as a signature's text.
fn exercise(data: &[u8]) {
    if let Ok(signature) = Signature::read(data) {
        assert_eq!(signature.as_bytes(), data);
        judge(&signature);
    }
    // A `.sig` file read through its bounded reader says what its bytes say.
    assert_eq!(
        Signature::read_from(data)
            .map(|signature| signature.into_bytes())
            .ok(),
        Signature::read(data)
            .map(|signature| signature.into_bytes())
            .ok(),
    );
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(signature) = Signature::read_text(text)
    {
        assert_eq!(signature.to_text(), text);
        judge(&signature);
    }
    let _ = key().verify(Namespace::Ledger, data, data);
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
        eprintln!("read_composite_signature: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
