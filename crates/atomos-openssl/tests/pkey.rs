// SPDX-License-Identifier: Apache-2.0

//! Properties of the key, number and signature layer, over arbitrary
//! input: a key decoder never panics, a number reads back as itself, and
//! a signature holds over its data and fails once a bit of it flips.

use atomos_openssl::bn::BigNum;
use atomos_openssl::ec::{EcGroup, EcKey};
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::sign::{Signer, Verifier};
use proptest::collection::vec;
use proptest::prelude::{ProptestConfig, any, prop_assert, prop_assert_eq, proptest};

/// A P-256 key and an Ed25519 key, made once for every case.
fn keys() -> &'static (PKey<Private>, PKey<Private>) {
    static KEYS: std::sync::OnceLock<(PKey<Private>, PKey<Private>)> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let p256 = PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a PKey");
        (p256, PKey::generate_ed25519().expect("Ed25519"))
    })
}

proptest! {
    // Each case is one parse, fast: more cases than the default 256 reach
    // more of the decoders' headers and lengths in the same second.
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_read_as_a_pem_key_never_panic(bytes in vec(any::<u8>(), 0..2048)) {
        drop(PKey::private_key_from_pem(&bytes));
        drop(PKey::public_key_from_pem(&bytes));
    }

    #[test]
    fn arbitrary_bytes_read_as_a_der_public_key_never_panic(bytes in vec(any::<u8>(), 0..2048)) {
        drop(PKey::public_key_from_der(&bytes));
    }

    #[test]
    fn pem_framed_garbage_never_panics(body in "[A-Za-z0-9+/=\n]{0,512}") {
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
        drop(PKey::public_key_from_pem(pem.as_bytes()));
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        drop(PKey::private_key_from_pem(pem.as_bytes()));
    }

    #[test]
    fn a_number_read_from_bytes_is_written_back_without_its_leading_zeros(
        bytes in vec(any::<u8>(), 0..256),
    ) {
        let number = BigNum::from_slice(&bytes).expect("a number");
        let significant: Vec<u8> = bytes.iter().copied().skip_while(|byte| *byte == 0).collect();
        prop_assert_eq!(number.to_vec(), significant.clone());
        prop_assert_eq!(
            number.to_vec_padded(i32::try_from(bytes.len()).expect("short")).expect("padded"),
            bytes
        );
        prop_assert_eq!(&*BigNum::from_slice(&significant).expect("a number"), &*number);
    }

    #[test]
    fn a_number_padded_shorter_than_itself_is_refused(bytes in vec(1u8.., 1..64)) {
        let number = BigNum::from_slice(&bytes).expect("a number");
        let shorter = i32::try_from(bytes.len() - 1).expect("short");
        prop_assert!(number.to_vec_padded(shorter).is_err());
    }

    #[test]
    fn a_number_written_in_decimal_reads_back_as_itself(bytes in vec(any::<u8>(), 0..64)) {
        let number = BigNum::from_slice(&bytes).expect("a number");
        let decimal = number.to_dec_str().expect("decimal");
        prop_assert_eq!(&*BigNum::from_dec_str(&decimal).expect("read"), &*number);
        let hexadecimal = number.to_hex_str().expect("hexadecimal");
        prop_assert_eq!(&*BigNum::from_hex_str(&hexadecimal).expect("read"), &*number);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-openssl's own tests of the digests it binds, in the layer no crate but atomos-cryptography links (decision 0261, C-CRYPTO-1; CONTRIBUTING.md §13)"
    )]
    fn an_ecdsa_signature_holds_and_fails_once_a_bit_flips(
        data in vec(any::<u8>(), 0..512),
        bit in any::<usize>(),
    ) {
        let key = &keys().0;
        let mut signer = Signer::new(MessageDigest::sha256(), key).expect("a signer");
        signer.update(&data).expect("fed");
        let signature = signer.sign_to_vec().expect("signed");
        let mut verifier = Verifier::new(MessageDigest::sha256(), key).expect("a verifier");
        verifier.update(&data).expect("fed");
        prop_assert!(verifier.verify(&signature).expect("checked"));

        let mut altered = signature;
        let bit = bit % (altered.len() * 8);
        altered[bit / 8] ^= 1 << (bit % 8);
        // A flipped bit may break the DER, which is an error, or leave a
        // signature that does not hold; it is never accepted.
        prop_assert!(!verifier.verify(&altered).unwrap_or(false));
    }

    #[test]
    fn an_ed25519_signature_holds_and_fails_once_a_bit_of_it_or_the_data_flips(
        data in vec(any::<u8>(), 1..512),
        bit in any::<usize>(),
    ) {
        let key = &keys().1;
        let signature = Signer::new_without_digest(key)
            .expect("a signer")
            .sign_oneshot_to_vec(&data)
            .expect("signed");
        // A verifier checks in one go once: each check has its own.
        let verifies = |signature: &[u8], data: &[u8]| {
            Verifier::new_without_digest(key)
                .expect("a verifier")
                .verify_oneshot(signature, data)
                .unwrap_or(false)
        };
        prop_assert!(verifies(&signature, &data));

        let mut altered = signature.clone();
        let at = bit % (altered.len() * 8);
        altered[at / 8] ^= 1 << (at % 8);
        prop_assert!(!verifies(&altered, &data));
        let mut other = data;
        let at = bit % (other.len() * 8);
        other[at / 8] ^= 1 << (at % 8);
        prop_assert!(!verifies(&signature, &other));
    }
}
