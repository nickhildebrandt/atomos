// SPDX-License-Identifier: Apache-2.0

//! A certificate someone else issued, read from its DER, and a signature
//! verified by its key, held to OpenSSL's own signer: every algorithm of
//! [`Algorithm`] verifies what OpenSSL signed with it, refuses what was
//! changed, and refuses a key beneath the floor or of another kind.

use atomos_cryptography::certificate::{Algorithm, Certificate, Error, RSA_FLOOR};
use atomos_cryptography::policy::Digest;
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer};
use openssl::x509::{X509, X509NameBuilder};

/// A certificate of `key`, signed by itself, its subject `name`.
fn certificate(key: &PKey<Private>, name: &str) -> Vec<u8> {
    let mut subject = X509NameBuilder::new().expect("a name");
    subject
        .append_entry_by_text("CN", name)
        .expect("a common name");
    let subject = subject.build();
    let mut builder = X509::builder().expect("a builder");
    builder.set_version(2).expect("version 3");
    builder.set_subject_name(&subject).expect("the subject");
    builder.set_issuer_name(&subject).expect("the issuer");
    builder.set_pubkey(key).expect("the key");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("now"))
        .expect("from");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("tomorrow"))
        .expect("to");
    builder.sign(key, MessageDigest::sha256()).expect("signed");
    builder.build().to_der().expect("DER")
}

fn rsa(bits: u32) -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(bits).expect("an RSA key")).expect("a key")
}

fn ec(curve: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(curve).expect("a curve");
    PKey::from_ec_key(EcKey::generate(&group).expect("an EC key")).expect("a key")
}

fn md(digest: Digest) -> MessageDigest {
    match digest {
        Digest::Sha256 => MessageDigest::sha256(),
        Digest::Sha384 => MessageDigest::sha384(),
        Digest::Sha512 => MessageDigest::sha512(),
    }
}

/// OpenSSL's signature of `message` under `algorithm`, as an XML signature
/// writes it: ECDSA's as its two integers, each as long as the order.
fn signed(key: &PKey<Private>, algorithm: Algorithm, message: &[u8]) -> Vec<u8> {
    match algorithm {
        Algorithm::Pkcs1(digest) | Algorithm::Pss(digest) => {
            let mut signer = Signer::new(md(digest), key).expect("a signer");
            if let Algorithm::Pss(_) = algorithm {
                signer.set_rsa_padding(Padding::PKCS1_PSS).expect("PSS");
                signer.set_rsa_mgf1_md(md(digest)).expect("MGF1");
                signer
                    .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                    .expect("the salt");
            }
            signer.update(message).expect("signed");
            signer.sign_to_vec().expect("a signature")
        }
        Algorithm::Ecdsa(digest) => {
            let hashed = openssl::hash::hash(md(digest), message).expect("a digest");
            let ec = key.ec_key().expect("an EC key");
            let signature = EcdsaSig::sign(&hashed, &ec).expect("a signature");
            let length = usize::try_from(ec.group().order_bits().div_ceil(8)).expect("a length");
            let mut out = signature
                .r()
                .to_vec_padded(i32::try_from(length).expect("i32"))
                .expect("r");
            out.extend(
                signature
                    .s()
                    .to_vec_padded(i32::try_from(length).expect("i32"))
                    .expect("s"),
            );
            out
        }
    }
}

/// Verifies: REQ-SIGN-154. Technique: differential testing against
/// OpenSSL's signer, over every algorithm and digest. Oracle: OpenSSL's
/// signature verifies, and the same signature over a message changed in
/// one byte does not.
#[test]
fn every_algorithm_verifies_openssl_s_signature_and_refuses_another_message() {
    let rsa = rsa(RSA_FLOOR);
    let p384 = ec(Nid::SECP384R1);
    for digest in [Digest::Sha256, Digest::Sha384, Digest::Sha512] {
        for (key, algorithm) in [
            (&rsa, Algorithm::Pkcs1(digest)),
            (&rsa, Algorithm::Pss(digest)),
            (&p384, Algorithm::Ecdsa(digest)),
        ] {
            let certificate = Certificate::from_der(&certificate(key, "signer")).expect("read");
            let signature = signed(key, algorithm, b"a list");
            assert!(
                certificate
                    .verifies(algorithm, b"a list", &signature)
                    .expect("judged"),
                "{algorithm:?}"
            );
            assert!(
                !certificate
                    .verifies(algorithm, b"a lisT", &signature)
                    .expect("judged"),
                "{algorithm:?}"
            );
        }
    }
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of the
/// curves taken. Oracle: the floor -- P-256 and P-521 verify as P-384
/// does.
#[test]
fn the_nist_curves_verify() {
    for curve in [Nid::X9_62_PRIME256V1, Nid::SECP521R1] {
        let key = ec(curve);
        let certificate = Certificate::from_der(&certificate(&key, "signer")).expect("read");
        let algorithm = Algorithm::Ecdsa(Digest::Sha512);
        let signature = signed(&key, algorithm, b"a list");
        assert!(
            certificate
                .verifies(algorithm, b"a list", &signature)
                .expect("judged")
        );
    }
}

/// Verifies: REQ-SIGN-154. Technique: equivalence partitioning of the
/// keys refused. Oracle: the floor -- RSA beneath 2048 bits, a curve not
/// NIST's, a key of another kind than the algorithm's and an ECDSA value
/// of no two halves are each refused by name, never judged.
#[test]
fn a_key_beneath_the_floor_or_of_another_kind_is_refused_by_name() {
    let weak = Certificate::from_der(&certificate(&rsa(1024), "weak")).expect("read");
    let refused = weak
        .verifies(Algorithm::Pkcs1(Digest::Sha256), b"m", b"s")
        .expect_err("weak");
    assert!(
        matches!(refused, Error::Weak { bits: 1024 }),
        "{}",
        atomos_error::said(&refused)
    );
    let brainpool =
        Certificate::from_der(&certificate(&ec(Nid::BRAINPOOL_P256R1), "brainpool")).expect("read");
    let refused = brainpool
        .verifies(Algorithm::Ecdsa(Digest::Sha256), b"m", b"ss")
        .expect_err("curve");
    assert!(
        matches!(refused, Error::Curve),
        "{}",
        atomos_error::said(&refused)
    );
    let p256 =
        Certificate::from_der(&certificate(&ec(Nid::X9_62_PRIME256V1), "p256")).expect("read");
    let refused = p256
        .verifies(Algorithm::Pss(Digest::Sha256), b"m", b"s")
        .expect_err("kind");
    assert!(
        matches!(refused, Error::Kind("RSA")),
        "{}",
        atomos_error::said(&refused)
    );
    let strong = Certificate::from_der(&certificate(&rsa(RSA_FLOOR), "strong")).expect("read");
    let refused = strong
        .verifies(Algorithm::Ecdsa(Digest::Sha256), b"m", b"ss")
        .expect_err("kind");
    assert!(
        matches!(refused, Error::Kind("elliptic-curve")),
        "{}",
        atomos_error::said(&refused)
    );
    for halves in [&b""[..], b"odd", &[1; 62], &[1; 66]] {
        let refused = p256
            .verifies(Algorithm::Ecdsa(Digest::Sha256), b"m", halves)
            .expect_err("halves");
        assert!(
            matches!(refused, Error::Halves { found, wanted: 64 } if found == halves.len()),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // A signature value of the wrong length is no signature of the key.
    assert!(
        !strong
            .verifies(Algorithm::Pkcs1(Digest::Sha256), b"m", b"short")
            .expect("judged")
    );
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of what is
/// read. Oracle: DER -- a certificate reads back as its bytes, its
/// digests are OpenSSL's of them, its key's digest is the same in every
/// certificate of the key, and what is not one certificate in DER alone is
/// refused.
#[test]
fn a_certificate_is_its_der_and_nothing_else() {
    let key = rsa(RSA_FLOOR);
    let der = certificate(&key, "Signer \u{e4}");
    let read = Certificate::from_der(&der).expect("read");
    assert_eq!(read.der(), der);
    assert_eq!(read.subject(), "commonName=Signer \u{e4}");
    assert_eq!(
        format!("{read:?}"),
        "Certificate(\"commonName=Signer \u{e4}\")"
    );
    assert_eq!(
        read.digest(Digest::Sha256).expect("a digest"),
        openssl::sha::sha256(&der).to_vec()
    );
    assert_eq!(read.digest(Digest::Sha512).expect("a digest").len(), 64);
    let again = Certificate::from_der(&certificate(&key, "another")).expect("read");
    assert_ne!(read, again);
    assert_eq!(
        read.key_digest().expect("a digest"),
        again.key_digest().expect("a digest")
    );
    assert_eq!(read.clone(), read);
    let refused = Certificate::from_der(b"no certificate").expect_err("refused");
    assert!(
        matches!(refused, Error::Unread(_)),
        "{}",
        atomos_error::said(&refused)
    );
    let mut trailing = der.clone();
    trailing.push(0);
    let refused = Certificate::from_der(&trailing).expect_err("refused");
    assert!(
        matches!(refused, Error::Encoding),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(atomos_error::said(&refused).contains("bytes after it"));
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of an RSA key
/// restricted to PSS (RFC 4055), as Germany's list is signed with.
/// Oracle: OpenSSL's signature by such a key verifies as PSS.
#[test]
fn an_rsa_key_restricted_to_pss_verifies_pss() {
    let key = openssl::pkey_ctx::PkeyCtx::new_id(openssl::pkey::Id::RSA_PSS)
        .and_then(|mut context| {
            context.keygen_init()?;
            context.set_rsa_keygen_bits(RSA_FLOOR)?;
            context.keygen()
        })
        .expect("an RSA-PSS key");
    let certificate = Certificate::from_der(&certificate(&key, "pss")).expect("read");
    let algorithm = Algorithm::Pss(Digest::Sha256);
    let signature = signed(&key, algorithm, b"a list");
    assert!(
        certificate
            .verifies(algorithm, b"a list", &signature)
            .expect("judged")
    );
    let refused = certificate
        .verifies(Algorithm::Pkcs1(Digest::Sha256), b"a list", &signature)
        .expect_err("PKCS #1 refused");
    assert!(
        matches!(refused, Error::Kind("RSA")),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: REQ-SIGN-155. Technique: equivalence partitioning of a
/// subject -- one naming a country, one naming none. Oracle: the subject
/// as OpenSSL built it.
#[test]
fn a_subject_s_country_is_read_where_it_names_one() {
    let key = rsa(RSA_FLOOR);
    let mut subject = X509NameBuilder::new().expect("a name");
    subject.append_entry_by_text("C", "GR").expect("a country");
    subject
        .append_entry_by_text("CN", "issuer")
        .expect("a common name");
    let subject = subject.build();
    let mut builder = X509::builder().expect("a builder");
    builder.set_version(2).expect("version 3");
    builder.set_subject_name(&subject).expect("the subject");
    builder.set_issuer_name(&subject).expect("the issuer");
    builder.set_pubkey(&key).expect("the key");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("now"))
        .expect("from");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("tomorrow"))
        .expect("to");
    builder.sign(&key, MessageDigest::sha256()).expect("signed");
    let der = builder.build().to_der().expect("DER");
    let named = Certificate::from_der(&der).expect("read");
    assert_eq!(named.country().as_deref(), Some("GR"));
    let unnamed = Certificate::from_der(&certificate(&key, "none")).expect("read");
    assert_eq!(unnamed.country(), None);
}
