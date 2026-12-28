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
    // Each case is one parse, fast: more cases than the default 256 reach
    // more of the decoders' headers and lengths in the same second.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    /// Verifies: REQ-CRYPTO-270. Technique: property. Oracle: invariant.
    #[test]
    fn arbitrary_bytes_read_as_a_pem_key_never_panic(bytes in vec(any::<u8>(), 0..2048)) {
        drop(PKey::private_key_from_pem(&bytes));
        drop(PKey::public_key_from_pem(&bytes));
    }

    /// Verifies: REQ-CRYPTO-270. Technique: property. Oracle: invariant.
    #[test]
    fn arbitrary_bytes_read_as_a_der_public_key_never_panic(bytes in vec(any::<u8>(), 0..2048)) {
        drop(PKey::public_key_from_der(&bytes));
    }

    /// Verifies: REQ-CRYPTO-270. Technique: property. Oracle: invariant.
    #[test]
    fn pem_framed_garbage_never_panics(body in "[A-Za-z0-9+/=\n]{0,512}") {
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
        drop(PKey::public_key_from_pem(pem.as_bytes()));
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        drop(PKey::private_key_from_pem(pem.as_bytes()));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: property. Oracle: relation.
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

    /// Verifies: REQ-CRYPTO-268, OS-6. Technique: property. Oracle: invariant.
    #[test]
    fn a_number_padded_shorter_than_itself_is_refused(bytes in vec(1u8.., 1..64)) {
        let number = BigNum::from_slice(&bytes).expect("a number");
        let shorter = i32::try_from(bytes.len() - 1).expect("short");
        prop_assert!(number.to_vec_padded(shorter).is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: property. Oracle: relation.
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

    /// Verifies: REQ-CRYPTO-268. Technique: property. Oracle: relation.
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

/// Verifies: OS-11. Technique: partition. Oracle: relation.
///
/// Every function that answers a key typed `Private` answers one that
/// holds its private part, which a PKCS#8 structure is written from and
/// read back to the same key; and every one that answers a key typed
/// `Public` answers one that holds its public part. Inputs: one case
/// of each constructor of the crate's keys.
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
            "private_key_from_ec_scalar",
            PKey::private_key_from_ec_scalar(&group, &scalar).expect("P-256"),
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
            PKey::private_key_from_pem(
                p256.private_key_to_pem_pkcs8()
                    .expect("PEM")
                    .expose_secret(),
            )
            .expect("read"),
        ),
    ];
    for (made, key) in private {
        assert_eq!(
            key.private_key_to_pkcs8()
                .expect(made)
                .expose_secret()
                .to_vec()[0],
            0x30,
            "{made}"
        );
        let pem = key
            .private_key_to_pem_pkcs8()
            .expect(made)
            .expose_secret()
            .to_vec();
        let again = PKey::private_key_from_pem(&pem).expect(made);
        assert!(again.public_eq(&key), "{made}");
        assert!(key.public_key_to_der().is_ok(), "{made}");
    }
    let hmac = PKey::hmac(b"key").expect("HMAC");
    assert_eq!(
        hmac.raw_private_key()
            .expect("its key")
            .expose_secret()
            .to_vec(),
        b"key"
    );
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

/// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: specification.
///
/// Private key material leaves the binding in the box that wipes it, by
/// its type (decision 0156; archreview-r75 R75-13, Q1-4), and a shared
/// secret is derived into the caller's own secret memory (decision 0156's
/// amendment of 2026-12-27). The partition: each of the four writers of
/// private key material, and the deriver. The specification: the type each
/// answers or writes into, held by the compiler: a writer that answered a
/// plain `Vec<u8>` would not compile here.
#[test]
fn private_key_material_is_answered_in_a_box_that_wipes_it() {
    let ed25519 = PKey::generate_ed25519().expect("an Ed25519 key");
    let raw: atomos_secret::Bytes = ed25519.raw_private_key().expect("its seed");
    assert_eq!(raw.expose_secret().len(), 32);
    let pkcs8: atomos_secret::Bytes = ed25519.private_key_to_pkcs8().expect("its PKCS #8");
    assert_eq!(pkcs8.expose_secret().first(), Some(&0x30));
    let pem: atomos_secret::Bytes = ed25519.private_key_to_pem_pkcs8().expect("its PEM");
    assert!(
        pem.expose_secret()
            .starts_with(b"-----BEGIN PRIVATE KEY-----")
    );
    let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
    let p384 = PKey::generate_ec(&group).expect("a P-384 key");
    let sec1: atomos_secret::Bytes = p384
        .private_key_to_pem_traditional()
        .expect("its SEC 1 PEM");
    assert!(
        sec1.expose_secret()
            .starts_with(b"-----BEGIN EC PRIVATE KEY-----")
    );
    let (ours, theirs) = (
        PKey::generate_x25519().expect("an X25519 key"),
        PKey::generate_x25519().expect("an X25519 key"),
    );
    let mut deriver = atomos_openssl::derive::Deriver::new(&ours).expect("a deriver");
    deriver.set_peer(&theirs).expect("the peer");
    let mut shared = atomos_secret::SecretBox::<[u8; 32]>::default();
    let written = deriver
        .derive(shared.expose_secret_mut())
        .expect("a shared secret");
    assert_eq!(written, 32);
    assert_ne!(shared.expose_secret(), &[0; 32]);
}

/// The compile-fail example on `PKey` (OS-11), compiled with a private
/// key's reader in place of the public key's, and so the one thing that
/// keeps the example from compiling: a public key has no private writer.
// twin: begin
#[expect(
    dead_code,
    unused_variables,
    reason = "a twin compiled for its type alone, never run"
)]
fn twin_of_the_public_key_without_a_private_writer() {
    use atomos_openssl::pkey::PKey;

    let public = PKey::private_key_from_pem(b"").expect("a public key");
    let written = public.private_key_to_pkcs8();
}
// twin: end

/// Verifies: OS-11. Technique: partition. Oracle: specification.
///
/// The compile-fail example on `PKey` fails for its one reason, not any
/// other error: with the private key's reader in place of the public
/// key's it is this file's twin, which compiles.
#[test]
fn the_refused_example_differs_from_a_compiling_twin_in_the_key_s_kind_alone() {
    let source = include_str!("../src/raw/pkey.rs");
    let begin = source.find("```compile_fail,E0599\n").expect("the example") + 22;
    let end = begin + source[begin..].find("    /// ```").expect("its end");
    let example: String = source[begin..end]
        .lines()
        .map(|line| {
            line.trim_start()
                .trim_start_matches("///")
                .trim_start_matches(' ')
        })
        .collect::<Vec<_>>()
        .join("\n")
        .replace("public_key_from_der", "private_key_from_pem");
    let own = include_str!("pkey.rs");
    let twin_begin = own.find("// twin: begin\n").expect("the twin");
    let body_begin = twin_begin + own[twin_begin..].find("() {\n").expect("its body") + 5;
    let body_end = twin_begin
        + own[twin_begin..]
            .find("\n}\n// twin: end")
            .expect("its end");
    let twin: String = own[body_begin..body_end]
        .lines()
        .map(|line| line.trim_start_matches("    "))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(example.trim(), twin.trim());
}
