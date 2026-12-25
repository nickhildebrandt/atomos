// SPDX-License-Identifier: Apache-2.0

//! The core of the binding through its public interface: the encodings and
//! digests against each other over arbitrary input (§7: every parser
//! boundary), and the preconditions the readers and writers of DER and PEM
//! rest on -- a callback's panic does not unwind into OpenSSL (OS-8), a
//! buffer is never handed over longer than OpenSSL counts (OS-6), a string
//! with a NUL is refused (OS-7), and malformed input is an error, not an
//! object (OS-4).

use std::ffi::c_int;
use std::panic::{self, AssertUnwindSafe};

use atomos_openssl::base64::{decode_block, encode_block};
use atomos_openssl::hash::{Hasher, MessageDigest, hash};
use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::sha::{sha1, sha224, sha256, sha384, sha512};
use atomos_openssl::symm::Cipher;
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_base64_writes_reads_back_as_itself(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let text = encode_block(&bytes);
        prop_assert_eq!(text.len(), bytes.len().div_ceil(3) * 4);
        prop_assert_eq!(decode_block(&text).expect("its own encoding"), bytes.clone());
        prop_assert_eq!(decode_block(&format!(" {text}\n")).expect("trimmed"), bytes);
    }

    #[test]
    fn decoding_arbitrary_text_never_panics(text in any::<String>()) {
        // Whatever it answers, an error or bytes, it answers.
        if let Ok(bytes) = decode_block(&text) {
            prop_assert!(bytes.len() <= text.len());
        }
    }

    #[test]
    fn decoding_arbitrary_base64_letters_never_panics(text in "[A-Za-z0-9+/=]{0,64}") {
        if let Ok(bytes) = decode_block(&text) {
            prop_assert!(bytes.len() <= text.len() / 4 * 3);
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-openssl's own tests of the digests it binds, in the layer no crate but atomos-cryptography links (decision 0261, C-CRYPTO-1; CONTRIBUTING.md §13)"
    )]
    #[expect(
        clippy::disallowed_types,
        reason = "OpenSSL's SHA-256 state, which this layer binds and no crate but atomos-cryptography links (decision 0261, C-CRYPTO-1; CONTRIBUTING.md §13)"
    )]
    fn every_digest_of_arbitrary_bytes_is_the_same_by_each_interface(
        bytes in proptest::collection::vec(any::<u8>(), 0..1024),
        cuts in proptest::collection::vec(any::<usize>(), 0..8),
    ) {
        let by_hash = |algorithm| hash(algorithm, &bytes).expect("a digest").to_vec();
        prop_assert_eq!(by_hash(MessageDigest::sha1()), sha1(&bytes).to_vec());
        prop_assert_eq!(by_hash(MessageDigest::sha224()), sha224(&bytes).to_vec());
        prop_assert_eq!(by_hash(MessageDigest::sha256()), sha256(&bytes).to_vec());
        prop_assert_eq!(by_hash(MessageDigest::sha384()), sha384(&bytes).to_vec());
        prop_assert_eq!(by_hash(MessageDigest::sha512()), sha512(&bytes).to_vec());
        // The same bytes in parts, cut where the cuts fall.
        let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (bytes.len() + 1)).collect();
        cuts.sort_unstable();
        let mut ends = cuts;
        ends.push(bytes.len());
        let mut parts = atomos_openssl::sha::Sha256::new();
        let mut start = 0;
        for &cut in &ends {
            parts.update(&bytes[start..cut]);
            start = cut;
        }
        prop_assert_eq!(parts.finish(), sha256(&bytes));
        for algorithm in [
            MessageDigest::sha1(),
            MessageDigest::sha224(),
            MessageDigest::sha256(),
            MessageDigest::sha384(),
            MessageDigest::sha512(),
        ] {
            let mut hasher = Hasher::new(algorithm).expect("a hasher");
            let mut start = 0;
            for &cut in &ends {
                hasher.update(&bytes[start..cut]).expect("fed");
                start = cut;
            }
            prop_assert_eq!(hasher.finish().expect("finished").to_vec(), by_hash(algorithm));
        }
    }
}

/// An Ed25519 key, and its PKCS#8 PEM encrypted under `passphrase`.
fn encrypted(passphrase: &[u8]) -> (PKey<Private>, Vec<u8>) {
    let key = PKey::generate_ed25519().expect("an Ed25519 key");
    let pem = key
        .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)
        .expect("encrypted");
    (key, pem)
}

#[test]
fn an_encrypted_key_opens_under_its_passphrase_from_either_reader() {
    let (key, pem) = encrypted(b"a passphrase");
    let opened = PKey::private_key_from_pem_passphrase(&pem, b"a passphrase").expect("opened");
    assert!(opened.public_eq(&key));
    let opened = PKey::private_key_from_pem_callback(&pem, |buffer| {
        buffer[..12].copy_from_slice(b"a passphrase");
        Ok(12)
    })
    .expect("opened");
    assert!(opened.public_eq(&key));
    assert!(PKey::private_key_from_pem_passphrase(&pem, b"another").is_err());
}

#[test]
fn a_panic_of_the_passphrase_callback_reaches_the_caller_after_openssl_returned() {
    let (_, pem) = encrypted(b"a passphrase");
    let unwound = panic::catch_unwind(AssertUnwindSafe(|| {
        PKey::private_key_from_pem_callback(&pem, |_| panic!("the callback's own panic"))
    }))
    .expect_err("the panic resumed");
    assert_eq!(
        unwound.downcast_ref::<&str>(),
        Some(&"the callback's own panic")
    );
    // OpenSSL returned normally: its queue on this thread is usable.
    drop(ErrorStack::get());
    assert!(PKey::private_key_from_pem_passphrase(&pem, b"a passphrase").is_ok());
}

#[test]
fn a_callback_s_error_or_overlong_answer_is_no_passphrase() {
    let (_, pem) = encrypted(b"a passphrase");
    let refused = PKey::private_key_from_pem_callback(&pem, |_| Err(ErrorStack::get()));
    assert!(refused.is_err());
    let refused = PKey::private_key_from_pem_callback(&pem, |buffer| Ok(buffer.len() + 1));
    assert!(refused.is_err());
}

#[test]
fn a_passphrase_is_its_bytes_a_nul_among_them_and_no_longer_than_openssl_s_buffer() {
    let (key, pem) = encrypted(b"a pass\0phrase");
    let opened = PKey::private_key_from_pem_passphrase(&pem, b"a pass\0phrase").expect("opened");
    assert!(opened.public_eq(&key));
    assert!(PKey::private_key_from_pem_passphrase(&pem, b"a pass").is_err());
    assert!(PKey::private_key_from_pem_passphrase(&pem, &[b'a'; 1025]).is_err());
}

#[test]
fn an_encrypted_key_is_refused_by_the_reader_handed_no_passphrase() {
    // Under the empty passphrase too: no reader tries it unasked.
    for passphrase in [&b"a passphrase"[..], b""] {
        let (_, pem) = encrypted(passphrase);
        assert!(PKey::private_key_from_pem(&pem).is_err());
    }
    let (key, pem) = encrypted(b"");
    let opened = PKey::private_key_from_pem_passphrase(&pem, b"").expect("asked for");
    assert!(opened.public_eq(&key));
}

#[test]
fn a_passphrase_longer_than_a_c_int_counts_is_refused_before_openssl_reads_it() {
    let key = PKey::generate_ed25519().expect("an Ed25519 key");
    // Zeroed, so the pages are mapped and never written.
    let passphrase = vec![0_u8; usize::try_from(c_int::MAX).expect("a C int") + 1];
    let refused = key
        .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), &passphrase)
        .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("more bytes than OpenSSL counts"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_key_written_as_der_and_pem_reads_back_and_malformed_input_is_refused() {
    let key = PKey::generate_ed25519().expect("an Ed25519 key");
    let der = key.public_key_to_der().expect("DER");
    assert!(
        PKey::public_key_from_der(&der)
            .expect("read back")
            .public_eq(&key)
    );
    let pem = key.private_key_to_pem_pkcs8().expect("PEM");
    assert!(
        PKey::private_key_from_pem(&pem)
            .expect("read back")
            .public_eq(&key)
    );
    assert!(
        PKey::public_key_from_der(&der[..der.len() - 1]).is_err(),
        "cut short"
    );
    assert!(PKey::public_key_from_der(b"").is_err(), "empty");
    assert!(PKey::private_key_from_pem(b"-----BEGIN PRIVATE KEY-----\n").is_err());
}
