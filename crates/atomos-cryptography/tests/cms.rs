// SPDX-License-Identifier: Apache-2.0

//! CMS's `SignedData` held to another implementation of it: OpenSSL's
//! `cms` command verifies what `atomos_cryptography::cms` writes, and what
//! it writes in ML-DSA, RFC 9882's post-quantum signature in CMS, the
//! module reads and verifies (decision 0368).

use std::path::Path;

use atomos_cryptography::base64;
use atomos_cryptography::certificate::{self, Certificate, Issuer, Request, Role, Serial};
use atomos_cryptography::cms::{
    self, Attributes, Content, ContentType, Draft, Identifier, Key, Signer, Unverified, Verifying,
};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_cryptography::policy::keys::{Algorithm, KeyKind};
use atomos_cryptography::policy::{CmsSignature, Digest, SecureBootSet};
use atomos_testkit::golden::Judged;

/// The fixture `name` of `tests/fixtures/cms/`, a PEM file, as the DER
/// it holds.
fn fixture_der(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cms")
        .join(name);
    unarmoured(&std::fs::read_to_string(path).expect("a fixture"))
}

/// The DER a PEM block holds.
fn unarmoured(text: &str) -> Vec<u8> {
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::decode(&body).expect("base64")
}

/// `openssl` run with `arguments` in `at`, which must succeed.
fn openssl(at: &Path, arguments: &[&str]) {
    let done = atomos_testkit::run::command("openssl")
        .args(arguments)
        .current_dir(at)
        .output()
        .expect("openssl is installed; the mechanism stage checks for it");
    assert!(
        done.status.success(),
        "openssl {arguments:?}: {}",
        String::from_utf8_lossy(&done.stderr)
    );
}

/// Verifies: REQ-SIGN-199. Technique: partition, differential. Oracle: reference.
/// OpenSSL 3.5's `cms` command, another implementation of RFC 9882, whose
/// `SignedData` of each ML-DSA parameter set these are
/// (`tests/fixtures/cms/make-fixtures.sh`).
#[test]
fn openssl_s_ml_dsa_signed_data_of_each_parameter_set_verifies_with_its_signer_s_key() {
    let mut keys = Vec::new();
    for (name, algorithm, digest) in [
        ("ml-dsa-44.p7s", CmsSignature::MlDsa44, Digest::Sha256),
        ("ml-dsa-65.p7s", CmsSignature::MlDsa65, Digest::Sha384),
        ("ml-dsa-87.p7s", CmsSignature::MlDsa87, Digest::Sha512),
    ] {
        let written = fixture_der(name);
        let signed = cms::read(&written).expect("read");
        assert_eq!(signed.content_type(), ContentType::Data, "{name}");
        assert_eq!(signed.content(), None, "{name}: detached");
        let info = &signed.signers()[0];
        assert_eq!(
            (info.algorithm(), info.digest(), info.signs_attributes()),
            (algorithm, digest, true),
            "{name}"
        );
        let key = signed
            .certificate(info)
            .expect("every carried certificate read")
            .expect("its certificate, carried")
            .public_key()
            .expect("its key");
        signed
            .verify(0, Some(&b"a document"[..]), Verifying::Key(&key))
            .expect("believed");
        assert_eq!(
            signed.verify(0, Some(&b"a documenT"[..]), Verifying::Key(&key)),
            Err(Unverified::Digest),
            "{name}"
        );
        // The signature's last byte changed.
        let mut forged = written.clone();
        if let Some(last) = forged.last_mut() {
            *last ^= 1;
        }
        let forged = cms::read(&forged).expect("read");
        assert_eq!(
            forged.verify(0, Some(&b"a document"[..]), Verifying::Key(&key)),
            Err(Unverified::Signature),
            "{name}"
        );
        keys.push((signed, key));
    }
    // Each set's signature with another set's key, or with an RSA key: a
    // key of another algorithm.
    let rsa = a_key(Kind::Rsa(RsaBits::B2048))
        .public()
        .expect("its public half");
    for (index, (signed, _)) in keys.iter().enumerate() {
        let (_, other) = &keys[(index + 1) % keys.len()];
        for key in [other, &rsa] {
            let refused = signed
                .verify(0, Some(&b"a document"[..]), Verifying::Key(key))
                .expect_err("refused");
            assert!(matches!(refused, Unverified::Key { .. }), "{refused:?}");
        }
    }
}

/// Verifies: REQ-SIGN-195, REQ-SIGN-196. Technique: partition,
/// differential. Oracle: reference. OpenSSL's PKCS #7 -- `smime -sign`;
/// the library `sbsign` and `osslsigncode` write Authenticode with --
/// signing with an RSA-2048 leaf under an RSA-4096 root and carrying both
/// in the order they were added, the root first and longer, out of DER's
/// order (`chain-pkcs7.p7s`, written by the oracle
/// `openssl_cms_and_smime_sign_with_a_chain_the_module_reads_in_its_order`
/// under `ATOMOS_BLESS=1`): read, its certificates in the order written,
/// and its signer verified with the leaf's key.
#[test]
fn a_pkcs7_openssl_signed_with_a_chain_is_read_in_its_order_and_verifies() {
    let signed = cms::read(&fixture_der("chain-pkcs7.p7s")).expect("read");
    let carried: Vec<&[u8]> = signed.certificates().collect();
    let info = &signed.signers()[0];
    let leaf = signed
        .certificate(info)
        .expect("every carried certificate read")
        .expect("the signer's certificate");
    let leaf_der = leaf.der().expect("DER");
    let [first, second] = carried.as_slice() else {
        panic!("two certificates, and these are {}", carried.len());
    };
    assert_eq!(*second, leaf_der.as_slice(), "the signer's last");
    assert!(
        first > second,
        "the root before the leaf: out of DER's order"
    );
    assert_eq!(
        (info.algorithm(), info.digest(), info.signs_attributes()),
        (CmsSignature::RsaPkcs1Sha256, Digest::Sha256, true)
    );
    let key = leaf.public_key().expect("its key");
    signed
        .verify(0, Some(&b"a document"[..]), Verifying::Key(&key))
        .expect("believed");
    assert_eq!(
        signed.verify(0, Some(&b"a documenT"[..]), Verifying::Key(&key)),
        Err(Unverified::Digest)
    );
}

/// A key of `kind`, made as the register's first kind of its algorithm is:
/// a test of this crate's own reaches no probe (C-CRYPTO-3). An RSA key is
/// a Secure Boot db key of the set of its size, the one kind that makes
/// RSA of every size a CMS signature here is written with.
fn a_key(kind: Kind) -> PrivateKey {
    if let Kind::Rsa(bits) = kind {
        return PrivateKey::made_for_secure_boot(KeyKind::SecureBootDb, SecureBootSet::of(bits))
            .expect("a key");
    }
    let registered = KeyKind::ALL
        .into_iter()
        .find(|each| each.algorithm() == Some(Algorithm::Key(kind)))
        .expect("a kind of the register of this algorithm");
    PrivateKey::made(registered).expect("a key")
}

/// A key of `kind` and its self-signed certificate.
fn certified(kind: Kind) -> (PrivateKey, Certificate) {
    let key = a_key(kind);
    let request = Request {
        subject: Some("a signer"),
        serial: Serial::Random,
        from: 0,
        until: 4_102_444_800,
        role: Role::Leaf,
        usage: None,
        names: &[],
        permitted: None,
    };
    let public = key.public().expect("its public half");
    #[expect(
        clippy::disallowed_methods,
        reason = "a CMS signer's certificate, which no profile makes (decision 0346)"
    )]
    let certificate = certificate::issue(&request, &public, Issuer::Itself(&key)).expect("issued");
    (key, certificate)
}

/// A directory of the test's own, under the target's.
fn directory(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("cms-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// Whether `openssl cms -verify` believes the `SignedData` in `signed` over
/// `content`, its signer's certificate `certificate`.
fn openssl_believes(at: &Path, signed: &[u8], content: &[u8], certificate: &Certificate) -> bool {
    std::fs::write(at.join("signed.p7s"), signed).expect("written");
    std::fs::write(at.join("content"), content).expect("written");
    std::fs::write(at.join("signer.pem"), certificate.pem().expect("PEM")).expect("written");
    let done = atomos_testkit::run::command("openssl")
        .args([
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-noverify",
            "-nointern",
            "-in",
            "signed.p7s",
            "-content",
            "content",
            "-certfile",
            "signer.pem",
            "-out",
            "/dev/null",
        ])
        .current_dir(at)
        .output()
        .expect("openssl is installed; the mechanism stage checks for it");
    done.status.success()
}

/// Verifies: REQ-SIGN-198. Technique: differential. Oracle: reference.
/// OpenSSL's `cms -verify`, the standard tool that reads CMS (REQ-SIGN-138).
#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_cms_believes_what_the_module_writes_in_each_written_signature_and_nothing_changed() {
    let directory = directory("written");
    let at = directory.path();
    for (kind, algorithm) in [
        (Kind::Rsa(RsaBits::B2048), CmsSignature::RsaPkcs1Sha256),
        (Kind::Rsa(RsaBits::B4096), CmsSignature::RsaPkcs1Sha256),
        (Kind::EcdsaP384, CmsSignature::EcdsaP384Sha384),
    ] {
        let (key, certificate) = certified(kind);
        for attributes in [Attributes::Signed, Attributes::None] {
            let by = Signer {
                identifier: Identifier::of(&certificate).expect("named"),
                algorithm,
            };
            let signed = Draft::new(Content::Detached(b"a document"), vec![by], &[], attributes)
                .expect("a draft")
                .sign(&[Key::Private(&key)])
                .expect("signed");
            assert!(
                openssl_believes(at, &signed, b"a document", &certificate),
                "{kind:?} {attributes:?}"
            );
            assert!(
                !openssl_believes(at, &signed, b"a documenT", &certificate),
                "{kind:?} {attributes:?}: a changed content is believed"
            );
        }
    }
}

/// Verifies: REQ-SIGN-199. Technique: differential. Oracle: reference.
/// OpenSSL's `cms -sign`, another implementation of RFC 9882, with its content
/// carried and detached.
#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_cms_signs_ml_dsa_87_and_the_module_reads_and_verifies_it() {
    let directory = directory("ml-dsa");
    let at = directory.path();
    let openssl = |arguments: &[&str]| openssl(at, arguments);
    std::fs::write(at.join("content"), b"a document").expect("written");
    openssl(&["genpkey", "-algorithm", "ML-DSA-87", "-out", "key.pem"]);
    openssl(&[
        "req",
        "-new",
        "-x509",
        "-key",
        "key.pem",
        "-subj",
        "/CN=signer",
        "-days",
        "1",
        "-out",
        "signer.pem",
    ]);
    for (carried, file) in [(false, "detached.p7s"), (true, "carried.p7s")] {
        let mut arguments = vec![
            "cms",
            "-sign",
            "-binary",
            "-md",
            "sha512",
            "-in",
            "content",
            "-signer",
            "signer.pem",
            "-inkey",
            "key.pem",
            "-outform",
            "DER",
            "-out",
            file,
        ];
        if carried {
            arguments.push("-nodetach");
        }
        openssl(&arguments);
        let signed = cms::read(&std::fs::read(at.join(file)).expect("written")).expect("read");
        let info = &signed.signers()[0];
        assert_eq!(info.algorithm(), CmsSignature::MlDsa87);
        let key = signed
            .certificate(info)
            .expect("every carried certificate read")
            .expect("carried")
            .public_key()
            .expect("its key");
        let detached = if carried {
            assert_eq!(signed.content(), Some(&b"a document"[..]));
            None
        } else {
            Some(&b"a document"[..])
        };
        signed
            .verify(0, detached, Verifying::Key(&key))
            .expect("believed");
    }
}

/// An RSA-4096 root and an RSA-2048 leaf beneath it, made by OpenSSL in
/// `at` as `root.pem`, `leaf.pem` and `leaf.key`: each certificate's DER,
/// the root's first.
fn openssl_s_chain(at: &Path) -> (Vec<u8>, Vec<u8>) {
    openssl(
        at,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:4096",
            "-nodes",
            "-keyout",
            "root.key",
            "-subj",
            "/CN=root",
            "-set_serial",
            "1",
            "-days",
            "36500",
            "-out",
            "root.pem",
        ],
    );
    openssl(
        at,
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "leaf.key",
            "-subj",
            "/CN=a signer beneath the root",
            "-out",
            "leaf.csr",
        ],
    );
    openssl(
        at,
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "root.pem",
            "-CAkey",
            "root.key",
            "-set_serial",
            "2",
            "-days",
            "36500",
            "-sha256",
            "-out",
            "leaf.pem",
        ],
    );
    let der = |name: &str| {
        Certificate::read_pem(&std::fs::read(at.join(name)).expect("written"))
            .and_then(|certificate| certificate.der())
            .expect("a certificate")
    };
    (der("root.pem"), der("leaf.pem"))
}

/// Verifies: REQ-SIGN-195, REQ-SIGN-196. Technique: differential. Oracle:
/// reference. OpenSSL's PKCS #7 (`smime -sign`; the library `sbsign` and
/// `osslsigncode` write Authenticode with) and its CMS (`cms -sign`), each
/// signing with an RSA-2048 leaf under an RSA-4096 root and carrying both:
/// the module reads each, its certificates in the order OpenSSL wrote them
/// -- PKCS #7's `SEQUENCE OF` in the order they were added, the root
/// `-certfile` names first, out of DER's order; CMS's `SET OF` in DER's --
/// and verifies the signer with the leaf's key. `ATOMOS_BLESS=1` writes the
/// PKCS #7 as the fixture `chain-pkcs7.p7s`.
#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_cms_and_smime_sign_with_a_chain_the_module_reads_in_its_order() {
    let directory = directory("chain");
    let at = directory.path();
    std::fs::write(at.join("content"), b"a document").expect("written");
    let (root, leaf) = openssl_s_chain(at);
    assert!(
        root > leaf,
        "the root, of the longer key, after the leaf in DER's order"
    );
    let key = Certificate::read_der(&leaf)
        .and_then(|certificate| certificate.public_key())
        .expect("the leaf's key");
    for (command, file, order) in [
        ("smime", "chain-pkcs7.p7s", [&root, &leaf]),
        ("cms", "chain-cms.p7s", [&leaf, &root]),
    ] {
        openssl(
            at,
            &[
                command,
                "-sign",
                "-binary",
                "-md",
                "sha256",
                "-in",
                "content",
                "-signer",
                "leaf.pem",
                "-inkey",
                "leaf.key",
                "-certfile",
                "root.pem",
                "-outform",
                "PEM",
                "-out",
                file,
            ],
        );
        let text = std::fs::read_to_string(at.join(file)).expect("written");
        let signed = cms::read(&unarmoured(&text)).expect("read");
        assert_eq!(
            signed.certificates().collect::<Vec<_>>(),
            order.map(Vec::as_slice),
            "{command}"
        );
        signed
            .verify(0, Some(&b"a document"[..]), Verifying::Key(&key))
            .expect("believed");
        if command == "smime" {
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/cms")
                .join(file);
            // Signed anew by each run, at the run's time: what the fixture
            // holds is its certificates' order, read above.
            atomos_testkit::golden::held_by(fixture, &text, |_| {
                Some(Judged::Alike(
                    "a signature made anew, its signing time the run's".to_owned(),
                ))
            });
        }
    }
}
