// SPDX-License-Identifier: Apache-2.0

//! An HPKE message as its recipient opens it (§7: every parser boundary;
//! roadmap M4.92): the input's first 1665 bytes an encapsulated key of
//! MLKEM1024-P384, read and decapsulated -- ML-KEM-1024's ciphertext and
//! the sender's P-384 point -- by the key of draft-ietf-hpke-pq-05
//! appendix A.6's `ikmR`, the key schedule run under its `info`, and the
//! rest opened as the context's first message under its first
//! encryption's `aad`. Read or refused, never a panic; and nothing opens
//! but the appendix's own first message, whose SHA-256 the target holds:
//! any other input that opened would be a forgery.

use std::sync::OnceLock;

use atomos_cryptography::digest::sha256;
use atomos_cryptography::hpke::{ENCAPSULATED_KEY, EncapsulatedKey, PrivateKey, RecipientContext};

/// Appendix A.6's `ikmR`.
const IKM: &str = "14c036a5e3c4af452baccdcd62cf818f250607076c299636e5c8074b3c757df1";

/// Appendix A.6's `info`.
const INFO: &[u8] = b"4f6465206f6e2061204772656369616e2055726e";

/// Appendix A.6's first encryption's `aad`, "Count-0".
const AAD: &[u8] = b"Count-0";

/// Appendix A.6's first plaintext.
const PLAIN: &[u8] = b"4265617574792069732074727574682c20747275746820626561757479";

/// The SHA-256 of the one input that opens: appendix A.6's `enc`, then its
/// first encryption's `ct`.
const OPENS: &str = "98ae61b7204cdcaae0f25a40132f77fe0fc0e57494ad5d5db78636842fd6a21d";

/// The recipient's key, derived once.
fn recipient() -> &'static PrivateKey {
    static RECIPIENT: OnceLock<PrivateKey> = OnceLock::new();
    RECIPIENT.get_or_init(|| {
        let material = hex::decode(IKM).expect("hexadecimal");
        PrivateKey::derive(&atomos_secret::bytes(&material)).expect("the appendix's key")
    })
}

/// One run: the input as an encapsulated key and a message.
fn exercise(data: &[u8]) {
    let Some((encapsulated, sealed)) = data.split_at_checked(ENCAPSULATED_KEY) else {
        return;
    };
    let Ok(encapsulated) = EncapsulatedKey::read(encapsulated) else {
        return;
    };
    assert_eq!(encapsulated.bytes(), &data[..ENCAPSULATED_KEY]);
    let Ok(mut context) = RecipientContext::new(recipient(), &encapsulated, INFO) else {
        return;
    };
    if let Ok(plain) = context.open(AAD, sealed) {
        assert_eq!(hex::encode(sha256(data)), OPENS, "a forgery opened");
        assert_eq!(plain.expose_secret().as_slice(), PLAIN);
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
        eprintln!("open_hpke_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
