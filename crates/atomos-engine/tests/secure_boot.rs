// SPDX-License-Identifier: Apache-2.0

//! Signing for Secure Boot (Q-137), held to `sbverify`, which checks an
//! Authenticode signature as firmware does: the hash over the ranges the
//! format names, and the signature over it by the certificate given.
//! Whether firmware boots what is signed is the acceptance tests', under
//! OVMF with Secure Boot on.

mod common;

use std::path::{Path, PathBuf};

use atomos_build_signer::secure_boot::{DbKey, Error};
use atomos_cryptography::certificate::{self, Certificate, Issuer};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_cryptography::policy::keys::KeyKind;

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
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn what_is_not_a_key_or_a_certificate_is_refused_by_name() {
    let Err(Error::Unusable { what, .. }) = DbKey::new("not pem", "not pem either") else {
        panic!("text that is not PEM");
    };
    assert_eq!(what, "the db key");
    let Err(Error::Unusable { what, why }) = DbKey::new(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "",
    ) else {
        panic!("a certificate where the key belongs");
    };
    assert_eq!(what, "the db key");
    assert!(why.contains("CERTIFICATE block"), "{why}");
    // An RSA key beside a certificate of a P-384 key, which no firmware
    // verifies a signature by: the certificate refused by name.
    let (key, _) = a_key_and_its_certificate(RsaBits::B2048);
    let ec = self_signed(
        &PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("an EC key"),
        "not RSA",
    );
    let refused = DbKey::new(&key, &ec).expect_err("an EC certificate");
    let said = atomos_error::said(&refused);
    assert!(
        matches!(refused, Error::Signature(_))
            && said.starts_with("secure boot: the db certificate: its key is no RSA key"),
        "{said}"
    );
}

#[test]
fn a_test_run_s_own_key_signs_and_is_every_run_s_anew() {
    // Roadmap M0.47: what `atomos test` makes of an image is signed with a
    // key of the run's own, never the db key -- a key made for it, which no
    // other run has.
    let first = DbKey::of_a_test_run().expect("a key of the run's own");
    let second = DbKey::of_a_test_run().expect("another");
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
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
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
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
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

#[test]
fn a_project_s_db_key_is_rsa_2048_named_for_it_never_expires_and_signs() {
    // Q-405, Q-202: what `atomos init` keeps for a project -- PKCS #8 and
    // X.509 in PEM, which the build reads back as its signer.
    let (key, certificate) =
        atomos_build_signer::secure_boot::made_for_a_project("lobby").expect("a project's key");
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
    let signer = DbKey::new(key.expose_secret(), &certificate).expect("the build's signer");
    assert_eq!(signer.certificate(), read.der().expect("DER"));
    // What every image it signs names as its project's (roadmap M8.51):
    // the same certificate, in PEM.
    assert_eq!(signer.certificate_pem(), certificate);
    assert!(signer.sign(pe32_plus()).is_ok());
    let (_, another) =
        atomos_build_signer::secure_boot::made_for_a_project("lobby").expect("again");
    assert_ne!(another, certificate, "every project's its own");
}

/// Verifies: REQ-SIGN-198. Technique: golden comparison. Oracle: reference.
/// RSA PKCS #1 v1.5 is deterministic, so one key and certificate sign one
/// module and one image as the same bytes, every run: a kernel module's
/// PKCS #7 and Authenticode's `SignedData`, held to the goldens of
/// `tests/golden/secure_boot/`. The key and certificate are OpenSSL's
/// (`tests/fixtures/secure_boot/README.md`); the goldens were blessed
/// (`ATOMOS_BLESS=1`) from the writer the oracles below hold to `sign-file`,
/// `sbverify` and OpenSSL's `cms -verify`, which a new blessing asks of the
/// new bytes again.
#[test]
fn a_fixed_key_signs_a_module_and_an_image_as_the_bytes_blessed() {
    let text = |name| String::from_utf8(common::fixture("secure_boot", name)).expect("PEM");
    let db = common::signing_with(&text("db.key"), &text("db.crt"));
    let module = a_module();
    let signed_module = db.module(&module).expect("signed");
    let (body, pkcs7) = split_module(&signed_module);
    assert_eq!(body, module.as_slice(), "the module itself is untouched");
    let signed_image = db.uki(pe32_plus()).expect("signed");
    let (_, authenticode) = atomos_image::authenticode::signed(&signed_image).expect("signed");
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/secure_boot");
    // Blessed again only once the oracles of sign-file, sbverify and
    // OpenSSL believe the new bytes.
    for (name, made) in [("module.p7s", pkcs7), ("authenticode.p7s", authenticode)] {
        atomos_testkit::golden::held(golden.join(name), made);
    }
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

#[test]
#[ignore = "an oracle: needs openssl and sbverify, and the mechanism stage runs it"]
fn sbverify_believes_what_the_db_key_signs_and_nothing_else() {
    let scratch = Scratch::new("believed");
    let (key, certificate) = certified_key(&scratch, "db");
    let db = common::signing_with(&key, &certificate);
    let signed = db.uki(pe32_plus()).expect("signed");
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
    assert_eq!(db.uki(pe32_plus()).expect("signed"), signed);
}

#[test]
#[ignore = "an oracle: needs sbverify, and the mechanism stage runs it"]
fn sbverify_believes_what_a_project_s_own_db_key_signs() {
    // The certificate `atomos init` makes (a leaf of its key's own, its
    // key's use a digital signature), as firmware's verifier takes it.
    let scratch = Scratch::new("project");
    let (key, certificate) =
        atomos_build_signer::secure_boot::made_for_a_project("lobby").expect("a project's key");
    std::fs::write(scratch.at("db.crt"), &certificate).expect("written");
    let signed = common::signing_with(key.expose_secret(), &certificate)
        .uki(pe32_plus())
        .expect("signed");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("db.crt"));
    assert!(believed, "{said}");
    // A test run's certificate is made the same way.
    let run = common::signing();
    let run_certificate =
        Certificate::read_der(run.db().expect("its certificate").certificate()).expect("DER");
    std::fs::write(scratch.at("run.crt"), run_certificate.pem().expect("PEM")).expect("written");
    let signed = run.uki(pe32_plus()).expect("signed");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("run.crt"));
    assert!(believed, "{said}");
}

#[test]
#[ignore = "an oracle: needs openssl and sbverify, and the mechanism stage runs it"]
fn sbverify_believes_an_image_whose_length_is_not_a_multiple_of_eight() {
    // The format pads what it hashes to eight bytes before the table; an
    // image that ends on an odd byte is where padding goes wrong.
    let scratch = Scratch::new("odd");
    let (key, certificate) = certified_key(&scratch, "db");
    let mut odd = pe32_plus();
    odd.extend_from_slice(b"three");
    let signed = common::signing_with(&key, &certificate)
        .uki(odd)
        .expect("signed");
    let (believed, said) = sbverify(&scratch, &signed, &scratch.at("db.crt"));
    assert!(believed, "{said}");
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_made_keys_that_are_not_each_other_s_are_refused_before_anything_is_signed() {
    let scratch = Scratch::new("mismatched");
    let (key, _) = certified_key(&scratch, "db");
    let (_, other) = certified_key(&scratch, "other");
    assert!(matches!(DbKey::new(&key, &other), Err(Error::Mismatched)));
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_made_db_key_signs_an_image_once() {
    let scratch = Scratch::new("twice");
    let (key, certificate) = certified_key(&scratch, "db");
    let db = common::signing_with(&key, &certificate);
    let signed = db.uki(pe32_plus()).expect("signed");
    // The signer, handed the image whole, finds its signature and refuses
    // it (the coordinator's ruling 1 on the enginesigning review).
    let refused = db.uki(signed).expect_err("refused");
    assert!(
        matches!(
            &refused,
            atomos_engine::signing::Error::Refused { asked, why }
                if *asked == atomos_signer::protocol::Operation::SignAuthenticode
                    && why.contains("the image is signed already")
        ),
        "{refused:?}"
    );
}

/// A kernel module's bytes: an ELF relocatable object of x86-64, as the
/// signer holds a module to, its body opaque to the format.
fn a_module() -> Vec<u8> {
    let body: Vec<u8> = (0u32..40_000)
        .map(|index| u8::try_from(index % 251).unwrap_or(0))
        .collect();
    atomos_testkit::machine_code::object_of_64_bits(&body)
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

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_believes_a_module_the_db_key_signs_and_nothing_else() {
    // The signature a kernel module carries (decision 0054), held to
    // OpenSSL's CMS verification, as the kernel's PKCS #7 parser checks it:
    // detached, the certificate given from outside.
    let scratch = Scratch::new("module");
    let (key, certificate) = certified_key(&scratch, "db");
    let db = common::signing_with(&key, &certificate);
    let module = a_module();
    let signed = db.module(&module).expect("signed");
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
        db.module(&signed).is_err(),
        "a signed module is signed again"
    );
}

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
    let db = common::signing_with(&key, &certificate);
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
    assert_eq!(db.module(&module).expect("signed"), theirs);
}

/// Verifies: REQ-BUILD-785. Technique: partition, fault injection. Oracle:
/// specification (the interface's errors, each naming what was asked).
/// Every request of a UKI's or a module's signing, and of an account's key
/// pair, its signer answering it each way it can -- signed, refused, gone, an answer the protocol does
/// not read as one, a certificate no firmware takes, a signature of
/// another key's: what is
/// signed is the signer's key's alone, and every fault ends the asking,
/// naming the request, with nothing signed.
#[test]
fn every_request_of_a_signature_is_signed_refused_or_ended_naming_it() {
    use atomos_engine::signing::Error as Asked;
    use atomos_signer::protocol::{Answer, Operation};

    type Ask = fn(&atomos_engine::signing::Signing) -> Result<Vec<u8>, Asked>;
    let image: Ask = |signing| signing.uki(pe32_plus());
    let module: Ask = |signing| signing.module(&a_module());
    let db: Ask = |signing| signing.db().map(|db| db.certificate().to_vec());
    let module_signer: Ask = |signing| signing.module_signer().map(|db| db.certificate().to_vec());
    let pair: Ask = |signing| {
        signing
            .ssh_pair("ssh-nick", "nick@gw")
            .map(|(public, _)| public.into_bytes())
    };
    let keys = || atomos_build_signer::Keys::of_a_test_run().expect("keys of the run's own");
    // Another key's signature: a run's own other key, over the same module.
    let another = DbKey::of_a_test_run().expect("another key");
    let others = another.sign_module(&a_module()).expect("signed");
    for (ask, first, operation) in [
        (image, Operation::DbCertificate, Operation::SignAuthenticode),
        (module, Operation::ModuleCertificate, Operation::SignModule),
        (db, Operation::DbCertificate, Operation::DbCertificate),
        (
            module_signer,
            Operation::ModuleCertificate,
            Operation::ModuleCertificate,
        ),
        (pair, Operation::PairSsh, Operation::PairSsh),
    ] {
        // Signed: what the signer's key made.
        assert!(ask(common::signing()).is_ok(), "{operation}");
        // Refused, saying why.
        let refused = common::answering_falsely(
            keys(),
            (operation, Answer::Refused("held by nobody here".to_owned())),
        );
        assert!(
            matches!(ask(&refused), Err(Asked::Refused { asked, why })
                if asked == operation && why == "held by nobody here"),
            "{operation}"
        );
        // Gone before it was asked: the first request finds nobody.
        assert!(
            matches!(ask(&common::gone()), Err(Asked::Unasked { asked, .. }) if asked == first),
            "{operation}"
        );
        // An answer of another kind, which the protocol reads as no answer
        // to what was asked.
        let other = common::answering_falsely(keys(), (operation, Answer::Signatures(Vec::new())));
        assert!(
            matches!(ask(&other), Err(Asked::Unasked { asked, .. }) if asked == operation),
            "{operation}"
        );
    }
    // What is no module -- the signed attributes of an image's
    // Authenticode, which begin as every DER does -- is asked nothing.
    assert!(matches!(
        common::gone().module(b"\x30\x82 attributes"),
        Err(Asked::NotAModule)
    ));
    // A certificate no firmware takes.
    let unusable = common::answering_falsely(
        keys(),
        (
            Operation::DbCertificate,
            Answer::Certificate(b"no certificate".to_vec()),
        ),
    );
    assert!(matches!(
        unusable.db(),
        Err(Asked::Unusable {
            what: "db certificate",
            ..
        })
    ));
    // A signature of another key's, laid into nothing.
    for (ask, operation) in [
        (image, Operation::SignAuthenticode),
        (module, Operation::SignModule),
    ] {
        let forged = common::answering_falsely(keys(), (operation, Answer::Signed(others.clone())));
        assert!(
            matches!(
                ask(&forged),
                Err(Asked::Signature(
                    atomos_image::signed_data::Error::Unbelieved { .. }
                ))
            ),
            "{operation}"
        );
    }
}
