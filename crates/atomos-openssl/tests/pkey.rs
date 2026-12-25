// SPDX-License-Identifier: Apache-2.0

//! Properties of the key, number and signature layer, over arbitrary
//! input: a key decoder never panics, a number reads back as itself, and
//! a signature holds over its data and fails once a bit of it flips; and a
//! key holds the part its type says (OS-11).

use atomos_openssl::bn::{BigNum, BigNumContext};
use atomos_openssl::ec::{EcGroup, EcPoint};
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{Id, KeyType, PKey, Private};
use atomos_openssl::sign::{Signer, Verifier};
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

/// A P-256 key and an Ed25519 key, made once for every case.
fn keys() -> &'static (PKey<Private>, PKey<Private>) {
    static KEYS: std::sync::OnceLock<(PKey<Private>, PKey<Private>)> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let p256 = PKey::generate_ec(&group).expect("a key");
        (p256, PKey::generate_ed25519().expect("Ed25519"))
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        512,
        "Each case is one parse, fast: more cases than the default 256 reach more of the \
        decoders' headers and lengths in the same second."
    ))]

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

/// Every function that answers a key typed `Private` answers one that
/// holds its private part, which a PKCS#8 structure is written from and
/// read back to the same key; and every one that answers a key typed
/// `Public` answers one that holds its public part. Technique: one case
/// of each constructor of the crate's keys.
///
/// Verifies: OS-11
#[test]
fn a_key_holds_the_part_its_type_says() {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
    let (p256, ed25519) = keys();
    let scalar = BigNum::from_u32(7).expect("a scalar");
    let mut context = BigNumContext::new().expect("a context");
    let mut point = EcPoint::new(&group).expect("a point");
    point
        .mul_generator(&group, &scalar, &mut context)
        .expect("seven times the generator");
    let private = [
        ("generate_ec", p256.clone()),
        ("generate_ed25519", ed25519.clone()),
        ("generate_x25519", PKey::generate_x25519().expect("X25519")),
        ("generate_rsa", PKey::generate_rsa(2048).expect("RSA")),
        (
            "private_key_from_ec_components",
            PKey::private_key_from_ec_components(&group, &scalar, &point).expect("P-256"),
        ),
        (
            "private_key_from_raw_bytes",
            PKey::private_key_from_raw_bytes(&[9; 32], Id::ED25519).expect("Ed25519"),
        ),
        (
            "private_key_from_seed",
            PKey::private_key_from_seed(KeyType::ML_DSA_87, &[3; 32]).expect("ML-DSA-87"),
        ),
        (
            "private_key_from_pem",
            PKey::private_key_from_pem(&p256.private_key_to_pem_pkcs8().expect("PEM"))
                .expect("read"),
        ),
    ];
    for (made, key) in private {
        assert_eq!(key.private_key_to_pkcs8().expect(made)[0], 0x30, "{made}");
        let pem = key.private_key_to_pem_pkcs8().expect(made);
        let again = PKey::private_key_from_pem(&pem).expect(made);
        assert!(again.public_eq(&key), "{made}");
        assert!(key.public_key_to_der().is_ok(), "{made}");
    }
    let hmac = PKey::hmac(b"key").expect("HMAC");
    assert_eq!(hmac.raw_private_key().expect("its key"), b"key");
    let public = [
        (
            "public_key_from_der",
            PKey::public_key_from_der(&p256.public_key_to_der().expect("DER")).expect("read"),
        ),
        (
            "public_key_from_ec_point",
            PKey::public_key_from_ec_point(&group, &point).expect("P-256"),
        ),
        (
            "public_key_from_raw_bytes",
            PKey::public_key_from_raw_bytes(&ed25519.raw_public_key().expect("raw"), Id::ED25519)
                .expect("Ed25519"),
        ),
    ];
    for (made, key) in public {
        let der = key.public_key_to_der().expect(made);
        assert!(
            PKey::public_key_from_der(&der).expect(made).public_eq(&key),
            "{made}"
        );
    }
}
