// SPDX-License-Identifier: Apache-2.0

//! A certificate someone else issued, read from its DER, and a signature
//! someone else made verified by its key, held to the `openssl` command as
//! the signer: every [`Algorithm`] verifies what the command signed in it,
//! refuses what was changed, and refuses a key beneath the policy's floor
//! or of another kind by name.

use std::path::Path;

use atomos_cryptography::certificate::{
    self, Algorithm, Certificate, Issuer, NistCurve, Request, Role, Serial, Unverifiable,
};
use atomos_cryptography::digest::{self, Sha2, SignatureFormat, Standard};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::FOREIGN_SIGNATURES;
use atomos_cryptography::public_key;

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
    directory: atomos_syscall_process::temporary::TemporaryDirectory,
}

impl Signer {
    /// A key of `genpkey`'s `options`, and its certificate for `subject`
    /// (`/C=GR/CN=issuer`, as `req -subj` writes one).
    fn new(options: &[&str], subject: &str) -> Self {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
    // Refused by the binding's reader, which reads one DER encoding and
    // nothing after it (REQ-CRYPTO-270), before the comparison below.
    let said = atomos_error::said(&refused);
    assert!(said.contains("bytes after the one DER encoding"), "{said}");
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
