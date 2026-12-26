// SPDX-License-Identifier: Apache-2.0

//! Signing for Secure Boot (Q-137), held to `sbverify`, which checks an
//! Authenticode signature as firmware does: the hash over the ranges the
//! format names, and the signature over it by the certificate given.
//! Whether firmware boots what is signed is the acceptance tests', under
//! OVMF with Secure Boot on.

use std::path::{Path, PathBuf};

use atomos_cryptography::certificate::{self, Certificate, Issuer};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_engine::secure_boot::{Error, Signer, Vouching};

/// A small PE32+ image, as a linker lays one out: headers, then two sections
/// of code and data, each its own bytes.
fn pe32_plus() -> Vec<u8> {
    const PE: u32 = 0x80;
    const OPTIONAL: u32 = PE + 24;
    const OPTIONAL_SIZE: u16 = 240;
    const TABLE: u32 = OPTIONAL + OPTIONAL_SIZE as u32;
    const HEADERS: u32 = 0x400;
    const SECTION: u32 = 0x200;
    let put16 = |image: &mut Vec<u8>, at: u32, value: u16| {
        let at = at as usize;
        image[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put32 = |image: &mut Vec<u8>, at: u32, value: u32| {
        let at = at as usize;
        image[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let mut image = vec![0u8; (HEADERS + 2 * SECTION) as usize];
    image[0..2].copy_from_slice(b"MZ");
    put32(&mut image, 0x3C, PE);
    image[PE as usize..PE as usize + 4].copy_from_slice(b"PE\0\0");
    put16(&mut image, PE + 4, 0x8664);
    put16(&mut image, PE + 6, 2);
    put16(&mut image, PE + 20, OPTIONAL_SIZE);
    put16(&mut image, PE + 22, 0x0022);
    put16(&mut image, OPTIONAL, 0x20B);
    put32(&mut image, OPTIONAL + 16, 0x1000);
    put32(&mut image, OPTIONAL + 32, 0x1000);
    put32(&mut image, OPTIONAL + 36, SECTION);
    put32(&mut image, OPTIONAL + 56, 0x3000);
    put32(&mut image, OPTIONAL + 60, HEADERS);
    put16(&mut image, OPTIONAL + 68, 10);
    put32(&mut image, OPTIONAL + 108, 16);
    for (index, name, characteristics) in [
        (0u32, b".text\0\0\0", 0x6000_0020u32),
        (1, b".data\0\0\0", 0xC000_0040),
    ] {
        let at = TABLE + index * 40;
        image[at as usize..at as usize + 8].copy_from_slice(name);
        put32(&mut image, at + 8, SECTION);
        put32(&mut image, at + 12, 0x1000 * (index + 1));
        put32(&mut image, at + 16, SECTION);
        put32(&mut image, at + 20, HEADERS + index * SECTION);
        put32(&mut image, at + 36, characteristics);
        let data = (HEADERS + index * SECTION) as usize..(HEADERS + (index + 1) * SECTION) as usize;
        for (byte, value) in image[data].iter_mut().zip((0u8..=255).cycle().step_by(7)) {
            *byte = value.wrapping_add(u8::try_from(index).unwrap_or(0));
        }
    }
    image
}

#[test]
fn what_is_not_a_key_or_a_certificate_is_refused_by_name() {
    let Err(Error::Unusable { what, .. }) = Signer::new("not pem", "not pem either") else {
        panic!("text that is not PEM");
    };
    assert_eq!(what, "the db key");
    let Err(Error::Unusable { what, why }) = Signer::new(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "",
    ) else {
        panic!("a certificate where the key belongs");
    };
    assert_eq!(what, "the db key");
    assert!(why.contains("CERTIFICATE block"), "{why}");
}

/// Verifies: REQ-SIGN-72. Technique: partition. Oracle: specification.
#[test]
fn a_certificate_whose_key_does_not_read_is_refused_as_the_certificate_s() {
    // The db certificate's key is read and held to the db key
    // before anything is signed. Technique: equivalence partition of the
    // certificate -- X.509 that reads, whose subject public key is of an
    // algorithm nobody defines. Oracle: RFC 5280's SubjectPublicKeyInfo,
    // whose key is read by its algorithm: one OpenSSL does not know gives
    // no key, said as the certificate's.
    /// rsaEncryption, 1.2.840.113549.1.1.1, as DER writes the OID.
    const RSA_ENCRYPTION: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    let (key, certificate) = a_key_and_its_certificate(RsaBits::B2048);
    let body: String = certificate
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let mut der = atomos_cryptography::base64::decode(&body).expect("base64");
    let at = der
        .windows(RSA_ENCRYPTION.len())
        .position(|window| window == RSA_ENCRYPTION)
        .expect("an RSA key's algorithm");
    // 1.2.840.113549.1.1.99, an arc PKCS #1 assigns nothing.
    der[at + RSA_ENCRYPTION.len() - 1] = 99;
    let encoded = atomos_cryptography::base64::encode(&der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    let foreign = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    );
    let Err(Error::Unusable { what, why }) = Signer::new(&key, &foreign) else {
        panic!("a certificate without a key that reads was taken");
    };
    assert_eq!(what, "the db certificate");
    assert!(why.starts_with("its key cannot be read: "), "{why}");
}

#[test]
fn a_test_run_s_own_key_signs_and_is_every_run_s_anew() {
    // Roadmap M0.47: what `atomos test` makes of an image is signed with a
    // key of the run's own, never the db key -- a key made for it, which no
    // other run has.
    let first = Signer::of_a_test_run().expect("a key of the run's own");
    let second = Signer::of_a_test_run().expect("another");
    assert_ne!(first.certificate(), second.certificate());
    let certificate = Certificate::read_der(first.certificate()).expect("X.509 in DER");
    assert_eq!(
        certificate.subject_common_name().as_deref(),
        Some("atomos test run")
    );
    let image = pe32_plus();
    let signed = first.sign(image.clone()).expect("signed");
    assert!(signed.len() > image.len(), "a signature hangs from it");
}

/// A db key and its self-signed certificate, made here, both in PEM: the
/// key PKCS #8, of `bits`, the certificate for a day.
fn a_key_and_its_certificate(bits: RsaBits) -> (String, String) {
    let key = PrivateKey::made(KeyKind::probe(Kind::Rsa(bits))).expect("a key");
    let certificate = self_signed(&key, "atomos db");
    (
        key.pem().expect("PKCS #8").expose_secret().to_owned(),
        certificate,
    )
}

/// A certificate of `key`'s own, `name` its subject, for a day from now,
/// in PEM.
fn self_signed(key: &PrivateKey, name: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let now = i64::try_from(now).expect("in range");
    atomos_pki::profile::issue(
        &atomos_pki::profile::Profile::SecureBootSigner { name },
        &key.public().expect("its public half"),
        Issuer::Itself(key),
        now,
        now + 86_400,
    )
    .map_err(|why| why.to_string())
    .and_then(|certificate| certificate.pem().map_err(|why| why.to_string()))
    .expect("signed")
}

/// Verifies: REQ-SIGN-69. Technique: partition. Oracle: specification.
#[test]
fn an_image_the_db_key_signed_is_vouched_for_and_no_other() {
    // What `atomos install --image` holds a finished build's UKI to.
    let (key, certificate) = a_key_and_its_certificate(RsaBits::B2048);
    let vouching = Vouching::new(&certificate).expect("a certificate");
    assert!(format!("{vouching:?}").starts_with("Vouching"));
    let db = Signer::new(&key, &certificate).expect("a key and its certificate");
    assert_eq!(vouching.certificate(), db.certificate(), "one certificate");
    let said = format!("{db:?}");
    assert!(
        said.starts_with("Signer { certificate: ") && !said.contains("key"),
        "{said}"
    );
    let signed = db.sign(pe32_plus()).expect("signed");
    vouching.vouches_for(&signed).expect("vouched for");
    let unvouched = |image: &[u8]| match vouching.vouches_for(image) {
        Err(Error::Unvouched(why)) => why,
        other => panic!("{other:?}"),
    };
    // A byte of a section changed: another image.
    let mut changed = signed.clone();
    changed[0x400] ^= 1;
    assert!(unvouched(&changed).contains("vouches for another image"));
    // Signed by another key, of another size too.
    for bits in [RsaBits::B2048, RsaBits::B4096] {
        let (other_key, other_certificate) = a_key_and_its_certificate(bits);
        let other = Signer::new(&other_key, &other_certificate)
            .expect("another")
            .sign(pe32_plus())
            .expect("signed");
        assert!(
            unvouched(&other).contains("names another signer"),
            "{bits:?}"
        );
    }
    // The signature's last byte changed: no signature of the key's.
    let (_, found) = atomos_image::authenticode::signed(&signed).expect("signed");
    let last = signed
        .windows(found.len())
        .position(|window| window == found.as_slice())
        .expect("the SignedData")
        + found.len()
        - 1;
    let mut forged = signed.clone();
    forged[last] ^= 1;
    assert!(unvouched(&forged).contains("not made with the db certificate's key"));
    // A signature shorter than the key's, and none at all.
    let tiny = atomos_image::authenticode::unsigned(pe32_plus())
        .expect("signable")
        .signed(b"tiny")
        .expect("fits");
    assert!(unvouched(&tiny).contains("shorter than the key's"));
    assert!(matches!(
        vouching.vouches_for(&pe32_plus()),
        Err(Error::Image(atomos_image::authenticode::Error::Unsigned))
    ));
    // What is no certificate, or one of no RSA key.
    assert!(matches!(
        Vouching::new("not pem"),
        Err(Error::Unusable {
            what: "the db certificate",
            ..
        })
    ));
    // A P-384 key, which signs its own certificate as ECDSA does.
    let ec = self_signed(
        &PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("an EC key"),
        "not RSA",
    );
    let Err(Error::Unusable { why, .. }) = Vouching::new(&ec) else {
        panic!("an EC certificate");
    };
    assert!(why.contains("no RSA key"), "{why}");
}

#[test]
fn a_project_s_db_key_is_rsa_2048_named_for_it_never_expires_and_signs() {
    // Q-405, Q-202: what `atomos init` keeps for a project -- PKCS #8 and
    // X.509 in PEM, which the build reads back as its signer.
    let (key, certificate) =
        atomos_engine::secure_boot::made_for_a_project("lobby").expect("a project's key");
    assert!(
        key.expose_secret()
            .starts_with("-----BEGIN PRIVATE KEY-----\n"),
        "PKCS #8"
    );
    let read = Certificate::read_pem(certificate.as_bytes()).expect("X.509 in PEM");
    assert_eq!(
        read.subject_common_name().as_deref(),
        Some("atomos lobby db")
    );
    assert_eq!(
        read.issuer_common_name().as_deref(),
        Some("atomos lobby db")
    );
    assert_eq!(
        read.public_key().expect("its key").kind(),
        Some(Kind::Rsa(RsaBits::B2048))
    );
    assert_eq!(
        certificate::written(read.not_after().expect("its end")).expect("written"),
        "Dec 31 23:59:59 9999 GMT"
    );
    let signer = Signer::new(key.expose_secret(), &certificate).expect("the build's signer");
    assert_eq!(signer.certificate(), read.der().expect("DER"));
    assert!(signer.sign(pe32_plus()).is_ok());
    let (_, another) = atomos_engine::secure_boot::made_for_a_project("lobby").expect("again");
    assert_ne!(another, certificate, "every project's its own");
}

// --- held to sbverify ------------------------------------------------------

/// A directory of its own, gone again afterwards.
struct Scratch(tempfile::TempDir);

impl Scratch {
    fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-secure-boot-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        )
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn at(&self, name: &str) -> PathBuf {
        self.path().join(name)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.at(name)).expect(name)
    }
}

/// A db key and its certificate, as OpenSSL makes them: RSA, 2048 bits.
fn certified_key(scratch: &Scratch, name: &str) -> (String, String) {
    let (key, certificate) = (format!("{name}.key"), format!("{name}.crt"));
    let made = atomos_testkit::run::command("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
        ])
        .arg(format!("/CN=atomos test {name}"))
        .arg("-keyout")
        .arg(scratch.at(&key))
        .arg("-out")
        .arg(scratch.at(&certificate))
        .output()
        .expect("openssl is installed; the mechanism stage checks for it");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    (scratch.read(&key), scratch.read(&certificate))
}

/// What `sbverify` says of `image` against `certificate`, and whether it
/// believes it.
fn sbverify(scratch: &Scratch, image: &[u8], certificate: &Path) -> (bool, String) {
    let file = scratch.at("image.efi");
    std::fs::write(&file, image).expect("written");
    let out = atomos_testkit::run::command("sbverify")
        .arg("--cert")
        .arg(certificate)
        .arg(&file)
        .output()
        .expect("sbverify is installed; the mechanism stage checks for it");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Verifies: REQ-SIGN-49, REQ-SIGN-50. Technique: differential, partition.
/// Oracle: reference (sbverify).
#[test]
#[ignore = "an oracle: needs openssl and sbverify, and the mechanism stage runs it"]
fn sbverify_believes_what_the_db_key_signs_and_nothing_else() {
    let scratch = Scratch::new("believed");
    let (key, certificate) = certified_key(&scratch, "db");
    let db = Signer::new(&key, &certificate).expect("a key and its certificate");
    let signed = db.sign(pe32_plus()).expect("signed");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("db.crt"));
    assert!(believed, "{said}");

    // Signed by somebody else's key: not believed.
    let _ = certified_key(&scratch, "other");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("other.crt"));
    assert!(!believed, "{said}");

    // One byte of a section changed after signing: not believed either.
    let mut changed = signed.clone();
    changed[0x400 + 0x123] ^= 1;
    let (believed, said) = sbverify(&scratch, &changed, &scratch.at("db.crt"));
    assert!(!believed, "{said}");

    // And the same image signed twice is the same bytes (§13).
    assert_eq!(db.sign(pe32_plus()).expect("signed"), signed);
}

/// Verifies: REQ-SIGN-49, REQ-SIGN-72. Technique: differential, partition.
/// Oracle: reference (sbverify).
#[test]
#[ignore = "an oracle: needs sbverify, and the mechanism stage runs it"]
fn sbverify_believes_what_a_project_s_own_db_key_signs() {
    // The certificate `atomos init` makes (a leaf of its key's own, its
    // key's use a digital signature), as firmware's verifier takes it.
    let scratch = Scratch::new("project");
    let (key, certificate) =
        atomos_engine::secure_boot::made_for_a_project("lobby").expect("a project's key");
    std::fs::write(scratch.at("db.crt"), &certificate).expect("written");
    let signed = Signer::new(key.expose_secret(), &certificate)
        .expect("the build's signer")
        .sign(pe32_plus())
        .expect("signed");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("db.crt"));
    assert!(believed, "{said}");
    // A test run's certificate is made the same way.
    let run = Signer::of_a_test_run().expect("a key of the run's own");
    let run_certificate = Certificate::read_der(run.certificate()).expect("DER");
    std::fs::write(scratch.at("run.crt"), run_certificate.pem().expect("PEM")).expect("written");
    let signed = run.sign(pe32_plus()).expect("signed");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("run.crt"));
    assert!(believed, "{said}");
}

/// Verifies: REQ-SIGN-49, REQ-SIGN-53. Technique: boundary, differential.
/// Oracle: reference (sbverify).
#[test]
#[ignore = "an oracle: needs openssl and sbverify, and the mechanism stage runs it"]
fn sbverify_believes_an_image_whose_length_is_not_a_multiple_of_eight() {
    // The format pads what it hashes to eight bytes before the table; an
    // image that ends on an odd byte is where padding goes wrong.
    let scratch = Scratch::new("odd");
    let (key, certificate) = certified_key(&scratch, "db");
    let mut odd = pe32_plus();
    odd.extend_from_slice(b"three");
    let signed = Signer::new(&key, &certificate)
        .expect("a key and its certificate")
        .sign(odd)
        .expect("signed");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("db.crt"));
    assert!(believed, "{said}");
}

/// Verifies: REQ-SIGN-51. Technique: partition. Oracle: specification.
#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_made_keys_that_are_not_each_other_s_are_refused_before_anything_is_signed() {
    let scratch = Scratch::new("mismatched");
    let (key, _) = certified_key(&scratch, "db");
    let (_, other) = certified_key(&scratch, "other");
    assert!(matches!(Signer::new(&key, &other), Err(Error::Mismatched)));
}

/// Verifies: REQ-SIGN-52. Technique: partition. Oracle: specification.
#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_made_db_key_signs_an_image_once() {
    let scratch = Scratch::new("twice");
    let (key, certificate) = certified_key(&scratch, "db");
    let db = Signer::new(&key, &certificate).expect("a key and its certificate");
    let signed = db.sign(pe32_plus()).expect("signed");
    assert!(matches!(
        db.sign(signed),
        Err(Error::Image(atomos_image::authenticode::Error::Signed))
    ));
}

/// A kernel module's bytes -- what is signed is opaque to the
/// format, so any bytes do.
fn a_module() -> Vec<u8> {
    let mut module = b"\x7fELF".to_vec();
    module.extend((0u32..40_000).map(|index| u8::try_from(index % 251).unwrap_or(0)));
    module
}

/// The PKCS #7 a signed module carries, and the module it signs: split
/// along the kernel's own trailer.
fn split_module(signed: &[u8]) -> (&[u8], &[u8]) {
    const MAGIC: &[u8] = b"~Module signature appended~\n";
    let body = signed
        .strip_suffix(MAGIC)
        .expect("the kernel's magic string");
    let (body, trailer) = body.split_at(body.len() - 12);
    assert_eq!(
        &trailer[..8],
        &[0, 0, 2, 0, 0, 0, 0, 0],
        "PKCS #7, nothing else said"
    );
    let length = u32::from_be_bytes(trailer[8..].try_into().expect("four bytes")) as usize;
    body.split_at(body.len() - length)
}

/// Verifies: REQ-SIGN-37. Technique: differential, partition.
/// Oracle: reference (OpenSSL's CMS verification).
#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_believes_a_module_the_db_key_signs_and_nothing_else() {
    // The signature a kernel module carries (decision 0054), held to
    // OpenSSL's CMS verification, as the kernel's PKCS #7 parser checks it:
    // detached, the certificate given from outside.
    let scratch = Scratch::new("module");
    let (key, certificate) = certified_key(&scratch, "db");
    let db = Signer::new(&key, &certificate).expect("a key and its certificate");
    let module = a_module();
    let signed = db.sign_module(&module).expect("signed");
    let (body, pkcs7) = split_module(&signed);
    assert_eq!(body, module.as_slice(), "the module itself is untouched");
    let verify = |content: &[u8]| {
        std::fs::write(scratch.at("module.ko"), content).expect("written");
        std::fs::write(scratch.at("module.p7s"), pkcs7).expect("written");
        atomos_testkit::run::command("openssl")
            .args([
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-noverify",
                "-nointern",
            ])
            .arg("-in")
            .arg(scratch.at("module.p7s"))
            .arg("-content")
            .arg(scratch.at("module.ko"))
            .arg("-certfile")
            .arg(scratch.at("db.crt"))
            .arg("-out")
            .arg("/dev/null")
            .output()
            .expect("openssl is installed; the mechanism stage checks for it")
    };
    let believed = verify(body);
    assert!(
        believed.status.success(),
        "{}",
        String::from_utf8_lossy(&believed.stderr)
    );
    let mut changed = module.clone();
    changed[100] ^= 1;
    assert!(
        !verify(&changed).status.success(),
        "a changed module is believed"
    );
    assert!(
        db.sign_module(&signed).is_err(),
        "a signed module is signed again"
    );
}

/// Verifies: REQ-SIGN-37. Technique: differential. Oracle: reference (the kernel's sign-file).
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_SIGN_FILE names the kernel's sign-file"]
fn a_module_is_signed_byte_for_byte_as_sign_file_signs_it() {
    // `sign-file` from Debian's `linux-kbuild`, the program
    // the kernel's build signs with. RSA PKCS #1 v1.5 is deterministic, so
    // the same key and module are the same bytes.
    let sign_file = std::env::var_os("ATOMOS_SIGN_FILE")
        .expect("ATOMOS_SIGN_FILE names linux-kbuild's scripts/sign-file");
    let scratch = Scratch::new("sign-file");
    let (key, certificate) = certified_key(&scratch, "db");
    let db = Signer::new(&key, &certificate).expect("a key and its certificate");
    let module = a_module();
    std::fs::write(scratch.at("module.ko"), &module).expect("written");
    let signed = atomos_testkit::run::command(sign_file)
        .arg("sha256")
        .arg(scratch.at("db.key"))
        .arg(scratch.at("db.crt"))
        .arg(scratch.at("module.ko"))
        .output()
        .expect("sign-file runs");
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let theirs = std::fs::read(scratch.at("module.ko")).expect("signed in place");
    assert_eq!(db.sign_module(&module).expect("signed"), theirs);
}
