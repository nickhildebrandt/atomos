// SPDX-License-Identifier: Apache-2.0

//! A token's signature, verified by the one verification of another's
//! signature (`PublicKey::verifies`) under the closed list of the policy's
//! `SignedTokens`, held to Project Wycheproof's published verdicts
//! (`tests/fixtures/wycheproof/README.md`): every valid signature verifies,
//! and no invalid one -- a signature changed, encoded in BER or past DER's
//! one form, `r` or `s` out of range or zero, a point that defeats a short
//! cut -- does, in both forms the standards write a signature in, a DER
//! one read to its integers by its one encoding, and through both forms a
//! key is written in, a `SubjectPublicKeyInfo` and a JSON Web Key.

use std::path::Path;

use atomos_cryptography::digest::content;
use atomos_cryptography::jose::{Jwk, Unusable};
use atomos_cryptography::policy::{self, Exception, Profile, Purpose, SignatureScheme, Status};
use atomos_cryptography::public_key::ecdsa_integers;

/// The directory of the published vectors.
fn published() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/wycheproof"
    ))
}

/// The file `name` of the published vectors, held to its line of
/// `SHA256SUMS` first.
fn vectors(name: &str) -> atomos_json::Value {
    let sums = std::fs::read_to_string(published().join("SHA256SUMS")).expect("SHA256SUMS");
    let pinned = sums
        .lines()
        .find_map(|line| line.strip_suffix(name)?.strip_suffix("  "))
        .expect("the file's line");
    let bytes = std::fs::read(published().join(name)).expect("the file");
    assert_eq!(
        atomos_hexadecimal::encode(content(&bytes)),
        pinned,
        "{name}"
    );
    atomos_json::from_slice(&bytes).expect("JSON")
}

/// The bytes a field of hexadecimal holds.
fn bytes(value: &atomos_json::Value) -> Vec<u8> {
    atomos_hexadecimal::decode(value.as_str().expect("a string")).expect("hexadecimal")
}

/// An integer of Wycheproof's, written in as few bytes as its sign allows,
/// as a coordinate `length` bytes long.
fn coordinate(value: &atomos_json::Value, length: usize) -> Vec<u8> {
    let integer = bytes(value);
    let significant = &integer[integer.iter().take_while(|byte| **byte == 0).count()..];
    let mut out = vec![0; length - significant.len()];
    out.extend_from_slice(significant);
    out
}

/// How a file writes its signatures.
#[derive(Clone, Copy)]
enum Form {
    /// DER, `ECDSA-Sig-Value`.
    Der,
    /// IEEE 1363, `r` and `s` one after the other.
    Fixed,
}

/// `signature`, an `ECDSA-Sig-Value` in DER, as its two integers each
/// `length` bytes long, one after the other: `None` where it is not in DER's
/// one encoding, or an integer is longer than the curve's.
fn fixed(signature: &[u8], length: usize) -> Option<Vec<u8>> {
    let (r, s) = ecdsa_integers(signature).ok()?;
    let mut out = Vec::with_capacity(2 * length);
    for integer in [r, s] {
        out.resize(out.len() + length.checked_sub(integer.len())?, 0);
        out.extend_from_slice(&integer);
    }
    Some(out)
}

/// Every case of the file `name`, of `scheme`'s keys and signatures in
/// `form`, run: how many were valid and how many invalid.
fn run(name: &str, scheme: SignatureScheme, form: Form) -> (usize, usize) {
    let file = vectors(name);
    let length = scheme.curve().coordinate_length();
    let (mut valid, mut invalid) = (0, 0);
    for group in file["testGroups"].as_array().expect("groups") {
        assert_eq!(
            group["sha"].as_str(),
            Some(scheme.digest().word()),
            "{name}"
        );
        let point = &group["publicKey"];
        let key = Jwk::from_point(
            scheme,
            &coordinate(&point["wx"], length),
            &coordinate(&point["wy"], length),
        )
        .expect("the group's key");
        assert_eq!(
            Jwk::from_der(scheme, &bytes(&group["publicKeyDer"])).expect("its DER"),
            key
        );
        let jwk = group.get("publicKeyJwk").map(|jwk| {
            // A P-256 key is EX-3's, a key inside a TPM: read under it.
            let text = jwk.to_string();
            let read = Jwk::read_under(text.as_bytes(), Exception::Ex3).expect("the group's JWK");
            assert_eq!(read, key);
            assert_eq!(Jwk::read(text.as_bytes()).is_ok(), scheme.granted(None));
            read
        });
        for case in group["tests"].as_array().expect("cases") {
            let message = bytes(&case["msg"]);
            let signature = match form {
                Form::Der => fixed(&bytes(&case["sig"]), length),
                Form::Fixed => Some(bytes(&case["sig"])),
            };
            let verified = signature.as_ref().is_some_and(|signature| {
                matches!(
                    key.key().verifies(
                        Purpose::SignedTokens,
                        scheme.algorithm(),
                        &message,
                        signature
                    ),
                    Ok(true)
                )
            });
            if let (Some(jwk), Some(signature)) = (&jwk, &signature) {
                assert_eq!(jwk.verify(&message, signature), verified);
            }
            match case["result"].as_str() {
                Some("valid") => {
                    assert!(verified, "{name}: case {}", case["tcId"]);
                    valid += 1;
                }
                Some("invalid") => {
                    assert!(!verified, "{name}: case {}", case["tcId"]);
                    invalid += 1;
                }
                other => panic!("{name}: a verdict of {other:?}"),
            }
        }
    }
    (valid, invalid)
}

/// Verifies: REQ-CRYPTO-262. Technique: differential (Project
/// Wycheproof's vectors, valid and invalid). Oracle: reference (the
/// verdicts Wycheproof publishes).
#[test]
fn a_dictated_key_verifies_exactly_the_signatures_wycheproof_calls_valid() {
    for (name, scheme, form, counts) in [
        (
            "ecdsa_secp384r1_sha384_test.json",
            SignatureScheme::EcdsaP384Sha384,
            Form::Der,
            (194, 310),
        ),
        (
            "ecdsa_secp256r1_sha256_test.json",
            SignatureScheme::EcdsaP256Sha256,
            Form::Der,
            (174, 310),
        ),
        (
            "ecdsa_secp384r1_sha384_p1363_test.json",
            SignatureScheme::EcdsaP384Sha384,
            Form::Fixed,
            (193, 87),
        ),
        (
            "ecdsa_secp256r1_sha256_p1363_test.json",
            SignatureScheme::EcdsaP256Sha256,
            Form::Fixed,
            (173, 89),
        ),
    ] {
        assert_eq!(run(name, scheme, form), counts, "{name}");
    }
}

/// Verifies: REQ-CRYPTO-262. Technique: partition, boundary. Oracle:
/// specification (RFC 7518 section 6.2.1.2: a coordinate at its full
/// length; SEC 1 section 3.2.2.1: a point on the curve).
#[test]
fn a_key_of_another_length_off_its_curve_or_on_another_is_refused() {
    let file = vectors("ecdsa_secp256r1_sha256_p1363_test.json");
    let group = &file["testGroups"][0];
    let x = coordinate(&group["publicKey"]["wx"], 32);
    let y = coordinate(&group["publicKey"]["wy"], 32);
    let scheme = SignatureScheme::EcdsaP256Sha256;
    let key = Jwk::from_point(scheme, &x, &y).expect("a key");
    assert_eq!(key.scheme(), scheme);
    for (x, y) in [(&x[1..], &y[..]), (&x[..], &[&[0][..], &y].concat()[..])] {
        assert_eq!(Jwk::from_point(scheme, x, y), Err(Unusable::Point));
    }
    assert_eq!(Jwk::from_point(scheme, &x, &x), Err(Unusable::Point));
    let der = key.key().der().expect("its DER");
    assert_eq!(
        Jwk::from_der(SignatureScheme::EcdsaP384Sha384, &der),
        Err(Unusable::Point),
        "a P-256 key is no P-384 key"
    );
    // An empty signature verifies not.
    assert!(!key.verify(b"", b""));
}

/// Verifies: REQ-CRYPTO-262. Technique: partition. Oracle: specification
/// (the policy's rows: each scheme a row of its own, its curve's digest,
/// the TPM's curve EX-3's and granted only where EX-3 holds).
#[test]
fn each_scheme_is_its_policy_row_and_its_curve_s_digest() {
    for (index, scheme) in SignatureScheme::ALL.into_iter().enumerate() {
        assert_eq!(scheme as usize, index);
        let row = scheme.row();
        assert_eq!(row.scheme, scheme);
        assert!(!row.places.is_empty() && !row.sources.is_empty());
        assert_eq!(scheme.digest().length(), scheme.curve().digest_length());
    }
    assert_eq!(SignatureScheme::EcdsaP384Sha384.row().exception, None);
    assert_eq!(
        SignatureScheme::EcdsaP256Sha256.row().exception,
        Some(Exception::Ex3)
    );
    // P-384 is verified from anyone; P-256 only where EX-3 holds.
    let granted = |scheme: SignatureScheme| {
        [None, Some(Exception::Ex2), Some(Exception::Ex3)].map(|under| scheme.granted(under))
    };
    assert_eq!(granted(SignatureScheme::EcdsaP384Sha384), [true; 3]);
    assert_eq!(
        granted(SignatureScheme::EcdsaP256Sha256),
        [false, false, true]
    );
    assert_eq!(
        Purpose::SignedTokens.row().status,
        Status::Held(Profile::SignedTokens(&policy::SIGNED_TOKENS))
    );
    assert_eq!(policy::SIGNED_TOKENS.schemes, SignatureScheme::ALL);
}
