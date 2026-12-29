// SPDX-License-Identifier: Apache-2.0

//! A certificate someone else issued, read from its DER, and a signature
//! someone else made verified by its key, held to the `openssl` command as
//! the signer: every [`Algorithm`] verifies what the command signed in it,
//! refuses what was changed, and refuses a key beneath the policy's floor
//! or of another kind by name.
//!
//! And chain verification, held to C2SP's x509-limbo: every case of the suite
//! whose verdict rests on what `certificate::verify` checks -- signatures,
//! times, `basicConstraints`, path lengths and name constraints, at
//! OpenSSL's security level 2, to the anchors the case trusts -- gets the
//! verdict limbo expects, but the few cases named below, where OpenSSL's
//! documented behaviour is not limbo's reading of RFC 5280.
//!
//! `tests/fixtures/limbo/limbo-subset.json` is those cases of limbo's
//! `limbo.json` at commit 815c1fbd1e84768bfb7d4b830f358a3e234a0901 of
//! <https://github.com/C2SP/x509-limbo> (Apache-2.0), each as limbo writes
//! it but for the leaf's private key, which no verification reads and the
//! repository does not hold; the README beside it says the rule that
//! selected them and how, and `SHA256SUMS` pins the file.

use std::path::Path;

use atomos_cryptography::base64::encode_url;
use atomos_cryptography::certificate::{
    self, Algorithm, Certificate, Issuer, NistCurve, Request, Role, Serial, Unverifiable,
};
use atomos_cryptography::digest::{self, Sha2, SignatureFormat, Standard};
use atomos_cryptography::jose::{self, Jwk, Jws, Unusable};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::{Exception, FOREIGN_SIGNATURES, Purpose, SignatureScheme};
use atomos_cryptography::public_key;
use atomos_json::Value;

/// The digests a signature someone else made may be over.
const DIGESTS: [Sha2; 3] = [Sha2::Sha256, Sha2::Sha384, Sha2::Sha512];

/// The `openssl` command in `directory` with `arguments`: the signer and
/// the issuer this crate's verifier is held to. Its output.
fn openssl_in(directory: &Path, arguments: &[&str]) -> Vec<u8> {
    let done = atomos_testkit::run::command("openssl")
        .args(arguments)
        .current_dir(directory)
        .output()
        .expect("openssl runs");
    assert!(
        done.status.success(),
        "openssl {arguments:?}: {}",
        String::from_utf8_lossy(&done.stderr)
    );
    done.stdout
}

/// A key the `openssl` command makes, kept in a directory of its own with
/// the certificate it issued itself for it.
struct Signer {
    /// The directory, removed when the signer is dropped.
    directory: tempfile::TempDir,
}

impl Signer {
    /// A key of `genpkey`'s `options`, and its certificate for `subject`
    /// (`/C=GR/CN=issuer`, as `req -subj` writes one).
    fn new(options: &[&str], subject: &str) -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let mut generating = vec!["genpkey", "-out", "key.pem"];
        generating.extend_from_slice(options);
        openssl_in(directory.path(), &generating);
        openssl_in(
            directory.path(),
            &[
                "req",
                "-new",
                "-x509",
                "-key",
                "key.pem",
                "-utf8",
                "-subj",
                subject,
                "-days",
                "1",
                "-outform",
                "DER",
                "-out",
                "certificate.der",
            ],
        );
        Self { directory }
    }

    /// An RSA key of `bits`.
    fn rsa(bits: u32) -> Self {
        Self::new(
            &[
                "-algorithm",
                "RSA",
                "-pkeyopt",
                &format!("rsa_keygen_bits:{bits}"),
            ],
            "/CN=signer",
        )
    }

    /// A key on the elliptic curve OpenSSL names `curve`.
    fn ec(curve: &str) -> Self {
        Self::new(
            &[
                "-algorithm",
                "EC",
                "-pkeyopt",
                &format!("ec_paramgen_curve:{curve}"),
            ],
            "/CN=signer",
        )
    }

    /// Its certificate's DER.
    fn der(&self) -> Vec<u8> {
        std::fs::read(self.directory.path().join("certificate.der")).expect("the certificate")
    }

    /// Its certificate, read.
    fn certificate(&self) -> Certificate {
        Certificate::read_der(&self.der()).expect("read")
    }

    /// Its signature of `message` under `algorithm`, as an XML signature
    /// writes it: ECDSA's as its two integers, each as long as `curve`'s
    /// order.
    fn signed(&self, algorithm: Algorithm, message: &[u8]) -> Vec<u8> {
        let at = self.directory.path();
        std::fs::write(at.join("message"), message).expect("written");
        let (Algorithm::Pkcs1(digest) | Algorithm::Pss(digest) | Algorithm::Ecdsa(digest)) =
            algorithm;
        let digest = match digest {
            Sha2::Sha256 => "-sha256",
            Sha2::Sha384 => "-sha384",
            Sha2::Sha512 => "-sha512",
        };
        let mut arguments = vec!["dgst", digest, "-sign", "key.pem", "-out", "signature"];
        let mgf1 = format!("rsa_mgf1_md:{}", &digest[1..]);
        if let Algorithm::Pss(_) = algorithm {
            arguments.extend([
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-sigopt",
                &mgf1,
            ]);
        }
        arguments.push("message");
        openssl_in(at, &arguments);
        let signature = std::fs::read(at.join("signature")).expect("the signature");
        let Algorithm::Ecdsa(_) = algorithm else {
            return signature;
        };
        let curve = self.curve();
        let (r, s) = public_key::ecdsa_integers(&signature).expect("an ECDSA signature");
        let mut halves = Vec::new();
        for integer in [r, s] {
            halves.resize(halves.len() + curve.order_length() - integer.len(), 0);
            halves.extend(integer);
        }
        halves
    }

    /// The curve of its key, as the `openssl` command names it.
    fn curve(&self) -> NistCurve {
        let text = openssl_in(
            self.directory.path(),
            &["pkey", "-in", "key.pem", "-noout", "-text"],
        );
        let text = String::from_utf8_lossy(&text);
        NistCurve::ALL
            .into_iter()
            .find(|curve| text.contains(&format!("NIST CURVE: {}", curve.word())))
            .expect("a NIST curve")
    }
}

/// Verifies: REQ-SIGN-154. Technique: differential testing against the
/// `openssl` command's signer, over every scheme and digest. Oracle: its
/// signature verifies, and the same signature over a message changed in
/// one byte does not.
#[test]
fn every_algorithm_verifies_openssl_s_signature_and_refuses_another_message() {
    let rsa = Signer::rsa(FOREIGN_SIGNATURES.rsa_floor);
    let p384 = Signer::ec("P-384");
    for digest in DIGESTS {
        for (signer, algorithm) in [
            (&rsa, Algorithm::Pkcs1(digest)),
            (&rsa, Algorithm::Pss(digest)),
            (&p384, Algorithm::Ecdsa(digest)),
        ] {
            let certificate = signer.certificate();
            let signature = signer.signed(algorithm, b"a list");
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

/// Verifies: REQ-SIGN-154. Technique: example-based testing of every curve
/// the policy takes. Oracle: the `openssl` command's signature on P-256
/// and on P-521 verifies as one on P-384 does (the owner's
/// D-20261224-1413-3).
#[test]
fn every_nist_curve_verifies() {
    for (name, curve) in [("P-256", NistCurve::P256), ("P-521", NistCurve::P521)] {
        let signer = Signer::ec(name);
        assert_eq!(signer.curve(), curve);
        let algorithm = Algorithm::Ecdsa(Sha2::Sha512);
        let signature = signer.signed(algorithm, b"a list");
        assert_eq!(signature.len(), 2 * curve.order_length());
        assert!(
            signer
                .certificate()
                .verifies(algorithm, b"a list", &signature)
                .expect("judged"),
            "{name}"
        );
    }
}

/// Verifies: REQ-SIGN-154. Technique: boundary-value analysis of the RSA
/// floor, and equivalence partitioning of the keys refused. Oracle: the
/// policy's floor -- RSA beneath 2048 bits, a curve not NIST's, a key of
/// another kind than the scheme's and an ECDSA value of no two halves are
/// each refused by name, never judged.
#[test]
fn a_key_beneath_the_floor_or_of_another_kind_is_refused_by_name() {
    let floor = FOREIGN_SIGNATURES.rsa_floor;
    let weak = Signer::rsa(floor - 1).certificate();
    let refused = weak
        .verifies(Algorithm::Pkcs1(Sha2::Sha256), b"m", b"s")
        .expect_err("weak");
    assert!(
        matches!(refused, Unverifiable::Weak { bits } if bits == floor - 1),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(atomos_error::said(&refused).contains("fewer than the 2048"));
    let koblitz = Signer::ec("secp256k1").certificate();
    let refused = koblitz
        .verifies(Algorithm::Ecdsa(Sha2::Sha256), b"m", b"ss")
        .expect_err("curve");
    assert!(
        matches!(refused, Unverifiable::Curve),
        "{}",
        atomos_error::said(&refused)
    );
    let p256 = Signer::ec("P-256").certificate();
    let refused = p256
        .verifies(Algorithm::Pss(Sha2::Sha256), b"m", b"s")
        .expect_err("kind");
    assert!(
        matches!(refused, Unverifiable::Kind("RSA")),
        "{}",
        atomos_error::said(&refused)
    );
    let edwards = Signer::new(&["-algorithm", "ED25519"], "/CN=signer").certificate();
    let refused = edwards
        .verifies(Algorithm::Pkcs1(Sha2::Sha256), b"m", b"s")
        .expect_err("kind");
    assert!(matches!(refused, Unverifiable::Kind("RSA")));
    let strong = Signer::rsa(floor).certificate();
    let refused = strong
        .verifies(Algorithm::Ecdsa(Sha2::Sha256), b"m", b"ss")
        .expect_err("kind");
    assert!(
        matches!(refused, Unverifiable::Kind("elliptic-curve")),
        "{}",
        atomos_error::said(&refused)
    );
    for halves in [&b""[..], b"odd", &[1; 62], &[1; 66]] {
        let refused = p256
            .verifies(Algorithm::Ecdsa(Sha2::Sha256), b"m", halves)
            .expect_err("halves");
        assert!(
            matches!(refused, Unverifiable::Halves { found, wanted: 64 } if found == halves.len()),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // A signature value of the wrong length, and an ECDSA integer of zero,
    // which no signature has, are no signature of the key.
    assert!(
        !strong
            .verifies(Algorithm::Pkcs1(Sha2::Sha256), b"m", b"short")
            .expect("judged")
    );
    let mut zero = vec![0; 32];
    zero.extend([1; 32]);
    assert!(
        !p256
            .verifies(Algorithm::Ecdsa(Sha2::Sha256), b"m", &zero)
            .expect("judged")
    );
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of what is
/// read. Oracle: DER and the `openssl` command -- a certificate reads back
/// as its bytes, its digests are those of its bytes, its key's digest is
/// the SHA-256 of the key the command writes and the same in every
/// certificate of the key, and what is not one certificate in DER alone is
/// refused: a byte after it, and a length written in more bytes than it
/// needs, the outer one's and the signature value's.
#[test]
fn a_certificate_is_its_der_and_nothing_else() {
    let signer = Signer::new(
        &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        "/CN=Signer \u{e4}",
    );
    let der = signer.der();
    let read = Certificate::read_der(&der).expect("read");
    assert_eq!(read.der().expect("DER"), der);
    assert_eq!(read.subject(), "commonName=Signer \u{e4}");
    for digest in DIGESTS {
        assert_eq!(
            read.digest(digest).expect("a digest"),
            digest.of(SignatureFormat::Xades, &der)
        );
    }
    assert_eq!(
        read.digest(Sha2::Sha256).expect("a digest"),
        read.fingerprint().expect("a fingerprint")
    );
    let key = openssl_in(
        signer.directory.path(),
        &["pkey", "-in", "key.pem", "-pubout", "-outform", "DER"],
    );
    assert_eq!(
        read.key_digest().expect("a digest"),
        digest::standard(Standard::SpkiPin, &key)
    );
    openssl_in(
        signer.directory.path(),
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "key.pem",
            "-subj",
            "/CN=another",
            "-days",
            "2",
            "-outform",
            "DER",
            "-out",
            "another.der",
        ],
    );
    let another = std::fs::read(signer.directory.path().join("another.der")).expect("written");
    let again = Certificate::read_der(&another).expect("read");
    assert_eq!(
        read.key_digest().expect("a digest"),
        again.key_digest().expect("a digest")
    );
    Certificate::read_der(b"no certificate").expect_err("refused");
    let mut trailing = der;
    trailing.push(0);
    let refused = Certificate::read_der(&trailing).expect_err("refused");
    assert!(atomos_error::said(&refused).contains("bytes after it"));
    trailing.pop();
    let der = trailing;
    // The outer SEQUENCE, `30 82 hh ll`, its length in two bytes, and the
    // signature, RSA's 256 bytes in a BIT STRING, `03 82 01 01 00`, last.
    let outer = der.get(..2).expect("a header");
    assert_eq!(outer, [0x30, 0x82]);
    let length = der
        .get(2..4)
        .and_then(|length| <[u8; 2]>::try_from(length).ok())
        .map(|length| usize::from(u16::from_be_bytes(length)))
        .expect("a length");
    assert_eq!(length + 4, der.len());
    let body = der.get(4..).expect("its content");
    let (content, value) = body.split_at(body.len() - 261);
    assert_eq!(
        value.get(..5).expect("a BIT STRING"),
        [0x03, 0x82, 0x01, 0x01, 0x00]
    );
    // A length in more bytes than it needs is BER, not DER (X.690, section
    // 10.1): the outer one, and the signature value's.
    let longer = u16::try_from(length + 1).expect("a length").to_be_bytes();
    for (what, respelled) in [
        (
            "the outer length",
            [&[0x30, 0x83, 0x00][..], der.get(2..).expect("the rest")].concat(),
        ),
        (
            "the signature value's length",
            [
                &[0x30, 0x82, longer[0], longer[1]][..],
                content,
                &[0x03, 0x83, 0x00, 0x01, 0x01],
                value.get(4..).expect("the value"),
            ]
            .concat(),
        ),
    ] {
        Certificate::read_der(&respelled).expect_err(what);
    }
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of an RSA key
/// restricted to PSS (RFC 4055), as Germany's list is signed with. Oracle:
/// the `openssl` command's signature by such a key verifies as PSS, and
/// the key is no key of PKCS #1 v1.5.
#[test]
fn an_rsa_key_restricted_to_pss_verifies_pss() {
    let signer = Signer::new(
        &["-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048"],
        "/CN=pss",
    );
    let certificate = signer.certificate();
    let algorithm = Algorithm::Pss(Sha2::Sha256);
    let signature = signer.signed(algorithm, b"a list");
    assert!(
        certificate
            .verifies(algorithm, b"a list", &signature)
            .expect("judged")
    );
    let refused = certificate
        .verifies(Algorithm::Pkcs1(Sha2::Sha256), b"a list", &signature)
        .expect_err("PKCS #1 refused");
    assert!(
        matches!(refused, Unverifiable::Restricted),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(atomos_error::said(&refused).contains("restricted to RSASSA-PSS"));
}

/// Verifies: REQ-SIGN-158. Technique: equivalence partitioning of a
/// subject -- one naming a country, one naming none. Oracle: the subject
/// as the `openssl` command wrote it.
#[test]
fn a_subject_s_country_is_read_where_it_names_one() {
    let named = Signer::new(&["-algorithm", "ED25519"], "/C=GR/CN=issuer").certificate();
    assert_eq!(named.country().as_deref(), Some("GR"));
    assert_eq!(named.subject(), "countryName=GR, commonName=issuer");
    let unnamed = Signer::new(&["-algorithm", "ED25519"], "/CN=none").certificate();
    assert_eq!(unnamed.country(), None);
    // A name's value OpenSSL cannot make text -- a UTF8String whose bytes
    // are no UTF-8, in the subject and the issuer alike -- refuses the
    // certificate as it is read: every subject read is text.
    let mut der = Signer::new(&["-algorithm", "ED25519"], "/C=GR/CN=abc").der();
    let written = [0x0c, 3, b'a', b'b', b'c'];
    let mut respelled = 0;
    let mut from = 0;
    while let Some(at) = der.get(from..).and_then(|rest| {
        rest.windows(written.len())
            .position(|window| window == written)
    }) {
        der.splice(from + at + 4..from + at + 5, [0xff]);
        respelled += 1;
        from += at + written.len();
    }
    assert_eq!(respelled, 2);
    assert!(Certificate::read_der(&der).is_err());
}

/// Verifies: REQ-SIGN-154. Technique: partition. Oracle: specification.
///
/// What is verified is never made (D-20261224-1413-3, EX-5): a P-521 key
/// and a key restricted to PSS, each verifying the signatures it makes
/// above, are of no kind the policy names, so neither signs a message nor
/// issues a certificate -- atomos signs with its standard alone.
#[test]
fn a_key_verified_alone_signs_nothing_and_issues_nothing() {
    for signer in [
        Signer::ec("P-521"),
        Signer::new(
            &["-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048"],
            "/CN=signer",
        ),
    ] {
        let pem = std::fs::read(signer.directory.path().join("key.pem")).expect("the key");
        let key = PrivateKey::read_pem(&pem).expect("read");
        assert_eq!(key.kind(), None);
        let unsigned = key.sign(b"a list").expect_err("refused");
        assert!(
            atomos_error::said(&unsigned).contains("signs nothing"),
            "{}",
            atomos_error::said(&unsigned)
        );
        let unissued = certificate::issue(
            &Request {
                subject: "verified alone",
                serial: Serial::Fixed(1),
                from: 1_797_897_600,
                until: 1_797_897_600 + 86_400,
                role: Role::Authority { path_length: 0 },
                purpose: None,
                names: &[],
                permitted: None,
            },
            &key.public().expect("its public half"),
            Issuer::Itself(&key),
        )
        .expect_err("refused");
        assert!(
            atomos_error::said(&unissued).contains("signs no certificate"),
            "{}",
            atomos_error::said(&unissued)
        );
    }
}

/// Verifies: REQ-CRYPTO-262. Technique: partition (the wide list's schemes
/// put to a token and to a document). Oracle: specification (the policy's
/// two scopes: `SignedTokens`, a closed list of ES384, and ES256 for a key
/// inside a TPM alone; `ForeignSignatures`, every scheme in common use).
///
/// The one verification of another's signature judges by the purpose its
/// caller names: RS256, and ES256 by a key no TPM holds, are refused for a
/// token -- by the verification, and by the JOSE that reads one -- and the
/// same signatures by the same keys are accepted for a document.
#[test]
fn rs256_and_es256_without_a_tpm_are_refused_for_a_token_and_accepted_for_a_document() {
    let said = |refused: &Unverifiable| atomos_error::said(refused);
    let token = |alg: &str, jwk: &str| Jws {
        protected: encode_url(format!(r#"{{"alg":"{alg}"{jwk}}}"#).as_bytes()),
        payload: encode_url(b"{}"),
        signature: String::new(),
    };
    // RS256: RSASSA-PKCS1 v1.5 over SHA-256 (RFC 7518 section 3.3).
    let rsa = Signer::rsa(FOREIGN_SIGNATURES.rsa_floor);
    let rs256 = Algorithm::Pkcs1(Sha2::Sha256);
    let mut signed = token("RS256", "");
    let input = signed.signing_input();
    let signature = rsa.signed(rs256, &input);
    let key = rsa.certificate().public_key().expect("its key");
    assert!(
        key.verifies(Purpose::ForeignSignatures, rs256, &input, &signature)
            .expect("judged")
    );
    let refused = key
        .verifies(Purpose::SignedTokens, rs256, &input, &signature)
        .expect_err("no token's scheme");
    assert!(
        matches!(refused, Unverifiable::Scheme(Purpose::SignedTokens)),
        "{}",
        said(&refused)
    );
    // JOSE names no RS256: the token is refused before any key is tried.
    signed.signature = encode_url(&signature);
    assert_eq!(
        signed.header(),
        Err(jose::Error::Algorithm("RS256".to_owned()))
    );
    // ES256 by a P-256 key that no TPM holds.
    let p256 = Signer::ec("P-256");
    let es256 = Algorithm::Ecdsa(Sha2::Sha256);
    let key = p256.certificate().public_key().expect("its key");
    let jwk = Jwk::from_der(
        SignatureScheme::EcdsaP256Sha256,
        &key.der().expect("its DER"),
    )
    .expect("a JWK");
    let written = String::from_utf8(atomos_json::to_vec(&jwk).expect("written")).expect("UTF-8");
    let mut signed = token("ES256", &format!(r#","jwk":{written}"#));
    let input = signed.signing_input();
    let signature = p256.signed(es256, &input);
    signed.signature = encode_url(&signature);
    assert!(
        key.verifies(Purpose::ForeignSignatures, es256, &input, &signature)
            .expect("judged")
    );
    // For a token, P-256 is EX-3's, a key inside a TPM: another party's
    // key is refused where it is read, alone or in a token's header.
    let scheme = Unusable::Scheme(SignatureScheme::EcdsaP256Sha256);
    assert_eq!(
        Jwk::read(written.as_bytes()),
        Err(jose::Error::Key(scheme.clone()))
    );
    assert_eq!(signed.header(), Err(jose::Error::Key(scheme)));
    // Where EX-3 holds, the same key and signature verify as a token's.
    let header = signed.header_under(Exception::Ex3).expect("EX-3's");
    assert_eq!(header.key.as_ref(), Some(&jwk));
    assert!(signed.verified_by(&jwk));
    // And what is no scheme of the closed list on either curve -- ES384 on
    // P-256, ECDSA on P-521 -- is a document's alone.
    let es384 = Algorithm::Ecdsa(Sha2::Sha384);
    let refused = key
        .verifies(
            Purpose::SignedTokens,
            es384,
            &input,
            &p256.signed(es384, &input),
        )
        .expect_err("no token's scheme");
    assert!(
        matches!(refused, Unverifiable::Scheme(Purpose::SignedTokens)),
        "{}",
        said(&refused)
    );
    let p521 = Signer::ec("P-521");
    let es512 = Algorithm::Ecdsa(Sha2::Sha512);
    let signature = p521.signed(es512, &input);
    let key = p521.certificate().public_key().expect("its key");
    assert!(
        key.verifies(Purpose::ForeignSignatures, es512, &input, &signature)
            .expect("judged")
    );
    assert!(matches!(
        key.verifies(Purpose::SignedTokens, es512, &input, &signature),
        Err(Unverifiable::Scheme(Purpose::SignedTokens))
    ));
    // A purpose that verifies no signature of another's verifies none.
    let refused = key
        .verifies(Purpose::Signature, es512, &input, &signature)
        .expect_err("no such purpose");
    assert!(
        matches!(refused, Unverifiable::Scheme(Purpose::Signature)),
        "{}",
        said(&refused)
    );
    assert_eq!(
        said(&refused),
        "the policy verifies no signature of this scheme for its purpose Signature"
    );
}

/// The cases taken, as they are vendored.
const SUBSET: &str = include_str!("fixtures/limbo/limbo-subset.json");

/// The digest of each file beside the test, as `sha256sum` writes it.
const SUMS: &str = include_str!("fixtures/limbo/SHA256SUMS");

/// How many cases the subset holds: a file emptied or cut fails here.
const CASES: usize = 55;

/// The cases whose verdict OpenSSL's verification does not share with
/// limbo, each with the behaviour of OpenSSL's that explains it. Each is
/// held to disagree, so that one OpenSSL comes to agree on leaves the list.
const DISAGREEMENTS: [(&str, &str); 7] = [
    (
        "rfc5280::validity::notafter-exact",
        "OpenSSL counts a certificate expired at its notAfter second itself: X509_cmp_time(3) \
         answers -1, the time past, for a time 'earlier than, or equal to' the one it is compared \
         with, where RFC 5280 section 4.1.2.5 takes notAfter as inclusive",
    ),
    (
        "rfc5280::nc::invalid-dnsname-leading-period",
        "OpenSSL reads a DNS constraint with a leading period as the names below it \
         (crypto/x509/v3_ncons.c, nc_dns), not as a malformed constraint to refuse -- as limbo's \
         own description of the case says",
    ),
    (
        "rfc5280::nc::nc-permits-invalid-dns-san",
        "OpenSSL does not check a dNSName's syntax: `.example.com` is matched against the \
         permitted subtree as text, and lies within it",
    ),
    (
        "rfc5280::nc::not-allowed-in-ee-noncritical",
        "OpenSSL applies a certificate's name constraints to the certificates below it alone, \
         and does not refuse the extension in an end entity, which RFC 5280 section 4.2.1.10 \
         reserves to a CA's certificate",
    ),
    (
        "rfc5280::nc::not-allowed-in-ee-critical",
        "OpenSSL applies a certificate's name constraints to the certificates below it alone, \
         and does not refuse the extension in an end entity, which RFC 5280 section 4.2.1.10 \
         reserves to a CA's certificate",
    ),
    (
        "rfc5280::nc::nc-forbids-alternate-chain-ica",
        "OpenSSL builds one chain and then checks it, name constraints among the checks; it \
         seeks another chain only where the first reaches no trusted certificate \
         (X509_VERIFY_PARAM_set_flags(3), X509_V_FLAG_NO_ALT_CHAINS), never where a chain to a \
         trusted root fails a constraint, as the other path of limbo's graph would need",
    ),
    (
        "rfc5280::nc::nc-forbids-same-chain-ica",
        "OpenSSL builds one chain and then checks it, name constraints among the checks; it \
         seeks another chain only where the first reaches no trusted certificate \
         (X509_VERIFY_PARAM_set_flags(3), X509_V_FLAG_NO_ALT_CHAINS), never where a chain to a \
         trusted root fails a constraint, as the other path of limbo's graph would need",
    ),
];

/// The namespaces the cases are taken from (the README's rule 1).
const NAMESPACES: [&str; 3] = ["pathlen::", "rfc5280::nc::", "rfc5280::validity::"];

/// The subset, read once its digest is the one pinned.
fn subset() -> Value {
    let pinned = SUMS
        .lines()
        .find_map(|line| line.strip_suffix("  limbo-subset.json"))
        .unwrap_or_else(|| panic!("SHA256SUMS names no limbo-subset.json"));
    assert_eq!(
        hex::encode(digest::content(SUBSET.as_bytes())),
        pinned,
        "limbo-subset.json is not the file pinned"
    );
    assert!(SUBSET.is_ascii(), "the subset is held to ASCII");
    atomos_json::from_str(SUBSET)
        .unwrap_or_else(|error| panic!("the subset is no JSON: {}", atomos_error::said(&error)))
}

/// The text of `case`'s field `key`, which limbo always writes.
fn text<'a>(case: &'a Value, key: &str) -> &'a str {
    case.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a case without its {key}: {case}"))
}

/// The certificates of `case`'s list `key`, in PEM, read; `None` where
/// OpenSSL reads one of them not.
fn certificates(case: &Value, key: &str) -> Option<Vec<Certificate>> {
    case.get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("a case without its {key}"))
        .iter()
        .map(|pem| {
            let pem = pem.as_str().unwrap_or_else(|| panic!("{key}: no PEM"));
            Certificate::read_pem(pem.as_bytes()).ok()
        })
        .collect()
}

/// The seconds since 1970 of a time as limbo writes a whole second in UTC,
/// `2024-04-01T00:00:00+00:00`: read by the test's own grammar and counted
/// by jiff's calendar, so that the moment never comes from OpenSSL's
/// `ASN1_TIME`, which the test judges.
fn seconds(time: &str) -> i64 {
    let number = |digits: &str| -> i64 {
        digits
            .parse()
            .unwrap_or_else(|_| panic!("{time}: {digits} is no number"))
    };
    let (date, clock) = time
        .strip_suffix("+00:00")
        .and_then(|time| time.split_once('T'))
        .unwrap_or_else(|| panic!("{time}: not a time in UTC"));
    let date: Vec<i64> = date.split('-').map(number).collect();
    let clock: Vec<i64> = clock.split(':').map(number).collect();
    let (&[year, month, day], &[hour, minute, second]) = (date.as_slice(), clock.as_slice()) else {
        panic!("{time}: not a date and a time of day")
    };
    let part = |value: i64| -> i8 {
        i8::try_from(value).unwrap_or_else(|_| panic!("{time}: {value} is out of its range"))
    };
    let year = i16::try_from(year).unwrap_or_else(|_| panic!("{time}: {year} is no year"));
    jiff::civil::DateTime::new(
        year,
        part(month),
        part(day),
        part(hour),
        part(minute),
        part(second),
        0,
    )
    .and_then(|moment| jiff::tz::TimeZone::UTC.to_timestamp(moment))
    .unwrap_or_else(|error| panic!("{time}: {}", atomos_error::said(&error)))
    .as_second()
}

/// Verifies: REQ-CRYPTO-264. Technique: differential. Oracle: reference
/// (x509-limbo's expected verdict of each case, its maintainers' reading
/// of RFC 5280), the disagreements named with OpenSSL's documented
/// behaviour.
#[test]
fn every_limbo_case_of_what_verify_checks_gets_limbo_s_verdict_but_those_named() {
    let subset = subset();
    let cases = subset
        .get("testcases")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("the subset has no testcases"));
    assert_eq!(cases.len(), CASES);
    let mut differing = Vec::new();
    let mut disagreeing = Vec::new();
    for case in cases {
        let id = text(case, "id");
        // The README's rules 1 to 5, held again: they are read from the
        // case alone.
        assert!(
            NAMESPACES.iter().any(|namespace| id.starts_with(namespace)),
            "{id}"
        );
        assert!(
            ["SERVER", "CLIENT"].contains(&text(case, "validation_kind")),
            "{id}"
        );
        for key in [
            "extended_key_usage",
            "key_usage",
            "signature_algorithms",
            "crls",
        ] {
            let list = case.get(key).and_then(Value::as_array);
            assert!(list.is_some_and(Vec::is_empty), "{id}: {key}");
        }
        assert!(
            case.get("max_chain_depth").is_some_and(Value::is_null),
            "{id}"
        );
        let features = case.get("features").and_then(Value::as_array);
        assert!(
            features.is_some_and(|features| features
                .iter()
                .all(|feature| feature.as_str() == Some("name-constraint-dn"))),
            "{id}"
        );
        let at = case
            .get("validation_time")
            .and_then(Value::as_str)
            .map(seconds);
        let leaf = Certificate::read_pem(text(case, "peer_certificate").as_bytes()).ok();
        let intermediates = certificates(case, "untrusted_intermediates");
        let anchors = certificates(case, "trusted_certs");
        // A certificate OpenSSL cannot read verifies nothing.
        let verified = match (leaf, intermediates, anchors) {
            (Some(leaf), Some(intermediates), Some(anchors)) => {
                certificate::verify(&leaf, &intermediates, &anchors, at).is_ok()
            }
            _ => false,
        };
        let found = if verified { "SUCCESS" } else { "FAILURE" };
        let expected = text(case, "expected_result");
        let named = DISAGREEMENTS.iter().any(|(named, _)| *named == id);
        if named {
            disagreeing.push(id);
        }
        if (found == expected) == named {
            differing.push(format!(
                "{id}: limbo expects {expected}, verify found {found}{}",
                if named {
                    ", and it is named a disagreement"
                } else {
                    ""
                }
            ));
        }
    }
    assert!(
        differing.is_empty(),
        "verdicts not as limbo's and the named disagreements say:\n{}",
        differing.join("\n")
    );
    assert_eq!(
        disagreeing.len(),
        DISAGREEMENTS.len(),
        "a disagreement named that is no case of the subset"
    );
}
