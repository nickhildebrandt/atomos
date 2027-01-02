// SPDX-License-Identifier: Apache-2.0

//! A UKI's signature made and believed ([`atomos_image::signed_data`]) and
//! a UKI admitted to be written by the certificates a running image names
//! and the version it says of itself ([`atomos_image::admission`], roadmap
//! M8.51) -- held to Authenticode as the build signs, and to `sbverify`,
//! which checks a signature as firmware does.

use std::path::Path;

use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::cms::{self, Attributes, Content, Draft, Identifier, Key};
use atomos_cryptography::policy::CmsSignature;
use atomos_image::admission::{self, Admitted, Refusal, SIGNERS, Unread};
use atomos_image::gpt::Guid;
use atomos_image::signature_list::{List, SHA256, Signature, X509};
use atomos_image::signed_data::{
    self, Error, Presented, Signatory, Untold, Unvouched, Verdict, Vouching, verdict,
};
use atomos_testkit::secure_boot::{ANOTHER, DbKey, NEXT, PROJECT};

/// A PE32+ image of `sections`, each its name and its bytes, in their order,
/// with the sixteen data directories a linker writes, the certificate
/// table's among them and empty: unsigned.
fn pe(sections: &[(&str, &[u8])]) -> Vec<u8> {
    const PE: usize = 0x40;
    const OPTIONAL: usize = PE + 24;
    const OPTIONAL_SIZE: usize = 240;
    const TABLE: usize = OPTIONAL + OPTIONAL_SIZE;
    let headers = (TABLE + 40 * sections.len()).next_multiple_of(0x200);
    let mut image = vec![0u8; headers];
    let put = |image: &mut Vec<u8>, at: usize, bytes: &[u8]| {
        image[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(&mut image, 0, b"MZ");
    put(&mut image, 0x3C, &0x40u32.to_le_bytes());
    put(&mut image, PE, b"PE\0\0");
    put(&mut image, PE + 4, &0x8664u16.to_le_bytes());
    put(
        &mut image,
        PE + 6,
        &u16::try_from(sections.len()).expect("few").to_le_bytes(),
    );
    put(&mut image, PE + 20, &240u16.to_le_bytes());
    put(&mut image, OPTIONAL, &0x20Bu16.to_le_bytes());
    put(
        &mut image,
        OPTIONAL + 60,
        &u32::try_from(headers).expect("small").to_le_bytes(),
    );
    put(&mut image, OPTIONAL + 108, &16u32.to_le_bytes());
    for (index, (name, bytes)) in sections.iter().enumerate() {
        let entry = TABLE + 40 * index;
        put(&mut image, entry, name.as_bytes());
        let length = u32::try_from(bytes.len()).expect("short").to_le_bytes();
        put(&mut image, entry + 8, &length);
        put(&mut image, entry + 16, &length);
        let at = u32::try_from(image.len()).expect("short").to_le_bytes();
        put(&mut image, entry + 20, &at);
        image.extend_from_slice(bytes);
    }
    image
}

/// The version every image of the tests says, unless it says another.
const VERSION: &str = "20261228t1200z";

/// A UKI saying `release` in its `.osrel`, its command line naming a root:
/// unsigned.
fn uki_saying(release: &str) -> Vec<u8> {
    pe(&[
        (".osrel", release.as_bytes()),
        (
            ".cmdline",
            format!("quiet roothash={}", "ab".repeat(32)).as_bytes(),
        ),
    ])
}

/// The os-release of an image of `version`.
fn release(version: &str) -> String {
    format!("ID=atomos\nIMAGE_ID=gw\nIMAGE_VERSION={version}\n")
}

/// `image` signed with `key`, as the build signs.
fn signed(image: Vec<u8>, key: &DbKey) -> Vec<u8> {
    Signatory::of(&key.certificate)
        .expect("a db certificate")
        .signed(image, &key.key)
        .expect("signed")
}

/// The certificates of `keys`, believed.
fn believing(keys: &[&DbKey]) -> Vouching {
    let certificates: Vec<Certificate> = keys
        .iter()
        .map(|key| Certificate::read_der(&key.certificate.der().expect("DER")).expect("read"))
        .collect();
    Vouching::new(&certificates).expect("believed")
}

/// A certificate of a P-384 key, which no firmware verifies a signature
/// by, in PEM: self-signed, `CN=not RSA`, a leaf whose key's use is a
/// digital signature, valid from 2026-12-30 for ten years. Frozen, as no
/// profile of `atomos-pki`'s issues one (decision 0346); its key was not
/// kept.
const OF_AN_EC_KEY: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwzCCAUmgAwIBAgIUf1wxtGCNBFUqYzF1LR8di98l5SswCgYIKoZIzj0EAwMw\n\
EjEQMA4GA1UEAwwHbm90IFJTQTAeFw0yNjEyMzAwMjM3MjNaFw0zNjEyMjcwMjM3\n\
MjNaMBIxEDAOBgNVBAMMB25vdCBSU0EwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAASV\n\
Qobni8TFjP4sCcu2ZWsdC8pUzsTDH1Lm/5mEjyS7lxe3AU7VKOcled0rR9FKBueZ\n\
E9AetUgIrMy1l3kn3ZU6DqlGVblah2SX9XJjNSQ9WgY4e5PwoZh5Oi0o3TmbqWWj\n\
YDBeMB0GA1UdDgQWBBSkhS7xmeQiHmWN4bcC0C63bXhS6jAfBgNVHSMEGDAWgBSk\n\
hS7xmeQiHmWN4bcC0C63bXhS6jAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIH\n\
gDAKBggqhkjOPQQDAwNoADBlAjA5sRc8d92K7nFKnIg6h3lYQKmPo/QIR8Mz+oWc\n\
ms27rD21/aL05TyoBE33VucolR4CMQDPJ2yaw3GSgTZ+tWOv6A9ed+JsaJH+HVcQ\n\
/zdKTRcbTuFPGDY1maB3p9QB5PVoMDI=\n\
-----END CERTIFICATE-----\n";

#[test]
fn an_image_the_db_key_signed_is_vouched_for_and_no_other() {
    // Requirement: Q-137 and roadmap M8.51 -- what `atomos install`, atomos
    // Setup and the updater hold a UKI to: the very SignedData the
    // project's key makes of its hash. Technique: partition over the
    // signer and the damage -- the key's, another's, none, the image
    // changed, the signature changed or cut short, no image. Oracle:
    // Authenticode as the format has it (the hash over the ranges
    // `authenticode` names), and OpenSSL's RSA.
    let vouching = believing(&[&PROJECT]);
    assert!(format!("{vouching:?}").starts_with("Vouching"));
    let signatory = vouching.first();
    assert!(format!("{signatory:?}").starts_with("Signatory { certificate: \""));
    assert_eq!(
        signatory.certificate(),
        PROJECT.certificate.der().expect("DER")
    );
    assert!(signatory.signs_with(&PROJECT.key) && !signatory.signs_with(&ANOTHER.key));
    let image = signed(uki_saying(&release(VERSION)), &PROJECT);
    assert_eq!(
        vouching.vouched(&image).expect("vouched for").fingerprint(),
        PROJECT.certificate.fingerprint().expect("its SHA-256")
    );
    // The same image signed twice is the same bytes (§13).
    assert_eq!(signed(uki_saying(&release(VERSION)), &PROJECT), image);
    // A byte of a section changed: other bytes than it vouches for.
    let mut changed = image.clone();
    let at = changed
        .windows(5)
        .position(|window| window == b"quiet")
        .expect("its line");
    changed[at] ^= 1;
    assert!(
        matches!(vouching.vouched(&changed), Err(Unvouched::Changed { .. })),
        "{:?}",
        vouching.vouched(&changed)
    );
    // Signed by another key: not this certificate's at all.
    let other = signed(uki_saying(&release(VERSION)), &ANOTHER);
    let Err(Unvouched::Foreign { believed }) = vouching.vouched(&other) else {
        panic!("another key's");
    };
    assert_eq!(
        believed,
        atomos_hexadecimal::encode(PROJECT.certificate.fingerprint().expect("its SHA-256"))
    );
    // The signature's last byte changed: no signature of the key's.
    let (_, found) = atomos_image::authenticode::signed(&image).expect("signed");
    let last = image
        .windows(found.len())
        .position(|window| window == found)
        .expect("the SignedData")
        + found.len()
        - 1;
    let mut forged = image.clone();
    forged[last] ^= 1;
    assert!(matches!(
        vouching.vouched(&forged),
        Err(Unvouched::Forged { .. })
    ));
    // A signature shorter than the key's, naming the certificate: changed.
    let short = atomos_image::authenticode::unsigned(uki_saying(&release(VERSION)))
        .expect("signable")
        .signed(&PROJECT.certificate.der().expect("DER"))
        .expect("fits");
    assert!(matches!(
        vouching.vouched(&short),
        Err(Unvouched::Changed { .. })
    ));
    // None at all, and no image.
    assert_eq!(
        vouching.vouched(&uki_saying(&release(VERSION))).map(|_| ()),
        Err(Unvouched::Unsigned)
    );
    let Err(Unvouched::NotAnImage(why)) = vouching.vouched(b"MZ, but no PE") else {
        panic!("no image");
    };
    assert!(why.contains("not an image a signature can cover"), "{why}");
    for refused in [
        Unvouched::Unsigned,
        Unvouched::NotAnImage("x".to_owned()),
        Unvouched::Foreign {
            believed: "ab".to_owned(),
        },
        Unvouched::Changed {
            signer: "ab".to_owned(),
        },
        Unvouched::Forged {
            signer: "ab".to_owned(),
        },
    ] {
        assert_ne!(refused.to_string(), "");
    }
}

#[test]
fn several_certificates_are_believed_and_what_is_none_is_refused_by_name() {
    // Requirement: roadmap M8.51 item 5 -- a version signed by the
    // project's next key is believed where the running image names both;
    // and what names no certificate firmware verifies is refused, saying
    // so. Technique: partition over the certificates named. Oracle: the
    // certificates' own keys.
    let both = Vouching::read_pem(&format!("{}{}", PROJECT.pem(), NEXT.pem())).expect("both");
    // The list's first certificate first, the others after it in their
    // order: one at least, by the type, never an empty first.
    let fingerprints =
        |signatories: &mut dyn Iterator<Item = &atomos_image::signed_data::Signatory>| {
            signatories
                .map(atomos_image::signed_data::Signatory::fingerprint)
                .collect::<Vec<_>>()
        };
    let (project, next) = (
        PROJECT.certificate.fingerprint().expect("its SHA-256"),
        NEXT.certificate.fingerprint().expect("its SHA-256"),
    );
    assert_eq!(both.first().fingerprint(), project);
    assert_eq!(fingerprints(&mut both.others().iter()), [next]);
    assert_eq!(fingerprints(&mut both.signatories()), [project, next]);
    let alone = believing(&[&PROJECT]);
    assert!(alone.others().is_empty());
    for key in [&*PROJECT, &*NEXT] {
        let image = signed(uki_saying(&release(VERSION)), key);
        assert_eq!(
            both.vouched(&image).expect("believed").fingerprint(),
            key.certificate.fingerprint().expect("its SHA-256")
        );
    }
    let foreign = signed(uki_saying(&release(VERSION)), &ANOTHER);
    let Err(Unvouched::Foreign { believed }) = both.vouched(&foreign) else {
        panic!("another key's");
    };
    assert_eq!(believed.matches(" and ").count(), 1, "{believed}");
    // None named, text that is no certificate, a certificate of no RSA key.
    assert!(matches!(Vouching::new(&[]), Err(Error::Nobody)));
    let unusable = |pem: &str| match Vouching::read_pem(pem) {
        Err(Error::Unusable { what, why }) => {
            assert_eq!(what, "the db certificate");
            why
        }
        other => panic!("{pem:?} read as {other:?}"),
    };
    assert_eq!(unusable("not pem"), "the text holds no certificate in PEM");
    let broken = unusable("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    assert!(broken.starts_with("not X.509 in PEM: "), "{broken}");
    let refused = Vouching::read_pem(OF_AN_EC_KEY).expect_err("an EC certificate");
    assert_eq!(
        refused.to_string(),
        "secure boot: the db certificate: its key is no RSA key of 2048, 3072 or 4096 bits and \
         the exponent 65537, which is what firmware verifies"
    );
    assert_eq!(
        Error::Nobody.to_string(),
        "secure boot: no certificate is named to believe a signature by"
    );
    // An image no signature can be put in.
    let Err(Error::Image(_)) = Signatory::of(&PROJECT.certificate)
        .expect("a db certificate")
        .signed(b"MZ, but no PE".to_vec(), &PROJECT.key)
    else {
        panic!("no image");
    };
    assert_eq!(
        Error::from(atomos_cryptography::cms::Unwritten::Signerless).to_string(),
        "secure boot: the signature could not be written"
    );
}

#[test]
fn a_module_s_signature_is_detached_and_names_its_signer_by_issuer_and_serial() {
    // Requirement: decision 0054 -- the kernel reads a module's PKCS #7
    // detached: content plain data, not carried, no certificates, the
    // signer by issuer and serial number, the signature last. Technique:
    // example. Oracle: `scripts/sign-file`'s form (the engine's
    // measurement holds it byte for byte), and the certificate's own DER.
    let signatory = Signatory::of(&PROJECT.certificate).expect("a db certificate");
    let module = b"a module";
    // RSA PKCS #1 v1.5 is deterministic: the signature over the module
    // itself, no attributes signed.
    let signature = PROJECT.key.sign(module).expect("signed");
    let detached = signatory.detached_by(module, &signature).expect("written");
    assert_eq!(detached[0], 0x30, "a SEQUENCE");
    assert!(detached.ends_with(&signature));
    let issuer = PROJECT.certificate.issuer_der().expect("its issuer");
    assert!(
        detached
            .windows(issuer.len())
            .any(|window| window == issuer)
    );
    let certificate = PROJECT.certificate.der().expect("DER");
    assert!(
        !detached
            .windows(certificate.len())
            .any(|window| window == certificate),
        "no certificate carried"
    );
}

#[test]
fn a_signature_another_key_made_is_laid_neither_in_an_image_nor_after_a_module() {
    // Requirement: REQ-BUILD-785 -- a build lays only the signature the
    // db certificate's key made of what it lays it in. Technique:
    // partition (an image, a module). Oracle: specification.
    let signatory = Signatory::of(&PROJECT.certificate).expect("a db certificate");
    let refused = |laid: Result<Vec<u8>, Error>, what: &str| {
        matches!(
            laid,
            Err(Error::Unbelieved { what: named, ref signer })
                if named == what
                    && *signer == atomos_hexadecimal::encode(signatory.fingerprint())
        )
    };
    let module = b"a module";
    let forged = ANOTHER.key.sign(module).expect("signed");
    assert!(refused(
        signatory.detached_by(module, &forged),
        "a kernel module"
    ));
    let (unsigned, hash) =
        atomos_image::signed_data::authenticode_hash(uki_saying(&release(VERSION)))
            .expect("signable");
    let message = signatory.authenticode_message(&hash).expect("attributes");
    let forged = ANOTHER.key.sign(&message).expect("signed");
    assert!(refused(
        signatory.signed_by(unsigned, &hash, &forged),
        "a UKI"
    ));
}

/// A running root of a test's: the certificates `named` at [`SIGNERS`].
fn root_naming(named: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a directory");
    let path = root.path().join(SIGNERS.trim_start_matches('/'));
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
    std::fs::write(path, named).expect("written");
    root
}

#[test]
fn an_image_is_admitted_by_the_running_image_s_certificates_and_its_signed_version() {
    // Requirement: roadmap M8.51 items 1, 3 and 4 -- an image admitted is
    // signed by a key whose certificate the running image names, and its
    // version is the one its signed os-release says; refused, it is said
    // as what it was found to be: another project's, not signed, damaged,
    // saying no version, older than the one that runs. Technique:
    // partition over signer, damage and version, each with its breaker.
    // Oracle: the certificates and os-release as the build writes them.
    let root = root_naming(&PROJECT.pem());
    let signers = admission::signers(root.path()).expect("read");
    let good = signed(uki_saying(&release(VERSION)), &PROJECT);
    let admitted = admission::admitted(&good, &signers).expect("admitted");
    assert_eq!(
        admitted,
        Admitted {
            version: VERSION.to_owned(),
            signer: PROJECT.certificate.fingerprint().expect("its SHA-256"),
        }
    );
    // Not older than the version that runs: equal or older admitted,
    // newer refused -- by the minute.
    for own in [VERSION, "20261228t1159z", "20250101t0000z"] {
        assert!(admitted.clone().not_older_than(own).is_ok(), "{own}");
    }
    assert_eq!(
        admitted.clone().not_older_than("20261228t1201z"),
        Err(Refusal::Older {
            version: VERSION.to_owned(),
            own: "20261228t1201z".to_owned(),
        })
    );
    assert_eq!(
        Refusal::Older {
            version: VERSION.to_owned(),
            own: "20261229t0000z".to_owned(),
        }
        .to_string(),
        "the image is version 20261228t1200z, older than 20261229t0000z, the version this \
         system runs: nothing older than what runs is written"
    );
    // Another project's key, and its breaker: the root naming it.
    let foreign = signed(uki_saying(&release(VERSION)), &ANOTHER);
    let refusal = admission::admitted(&foreign, &signers).expect_err("another project's");
    assert_eq!(
        refusal.to_string(),
        format!(
            "the image is signed by another project's key, not by this project's ({}): a \
             machine of this project starts nothing another project signed, and it is not \
             written",
            atomos_hexadecimal::encode(PROJECT.certificate.fingerprint().expect("its SHA-256"))
        )
    );
    let other = root_naming(&ANOTHER.pem());
    assert!(
        admission::admitted(&foreign, &admission::signers(other.path()).expect("read")).is_ok()
    );
    // Unsigned.
    assert_eq!(
        admission::admitted(&uki_saying(&release(VERSION)), &signers),
        Err(Refusal::Unsigned)
    );
    // Signed, and saying no version, or none written as one.
    for said in ["ID=atomos\n", "ID=atomos\nIMAGE_VERSION=latest\n"] {
        assert_eq!(
            admission::admitted(&signed(uki_saying(said), &PROJECT), &signers),
            Err(Refusal::Unversioned),
            "{said}"
        );
    }
    let unsaid = signed(pe(&[(".cmdline", b"quiet")]), &PROJECT);
    assert_eq!(
        admission::admitted(&unsaid, &signers),
        Err(Refusal::Unversioned)
    );
    let not_text = signed(pe(&[(".osrel", &[0xff, 0xfe])]), &PROJECT);
    assert_eq!(
        admission::admitted(&not_text, &signers),
        Err(Refusal::Unversioned)
    );
    for refusal in [
        Refusal::Unsigned,
        Refusal::Unversioned,
        Refusal::Damaged("x".to_owned()),
    ] {
        let said = atomos_error::said(&refusal);
        assert!(said.ends_with("not written"), "{said}");
    }
}

#[test]
fn an_image_changed_after_it_was_signed_or_no_image_is_refused_as_damaged() {
    // Requirement: roadmap M8.51 item 4 -- damage is said as damage, how
    // it was found. Technique: breakers of the partition's damage class.
    // Oracle: the bytes a signature covers, and the signature's own.
    let root = root_naming(&PROJECT.pem());
    let signers = admission::signers(root.path()).expect("read");
    let good = signed(uki_saying(&release(VERSION)), &PROJECT);
    // Changed after it was signed, its signature changed, or no image at
    // all.
    let mut changed = good.clone();
    let at = changed
        .windows(13)
        .position(|window| window == b"IMAGE_VERSION")
        .expect("its version");
    changed[at + 14] = b'3';
    let Err(Refusal::Damaged(why)) = admission::admitted(&changed, &signers) else {
        panic!("damaged");
    };
    assert!(
        why.contains("the image was changed after it was signed"),
        "{why}"
    );
    let Err(Refusal::Damaged(why)) = admission::admitted(b"MZ", &signers) else {
        panic!("no image");
    };
    assert!(
        why.starts_with("it is no image a signature covers"),
        "{why}"
    );
    let mut forged = good.clone();
    // The table's padding past the SignedData is no byte of the signature:
    // the last of the SignedData itself is.
    let (_, found) = atomos_image::authenticode::signed(&good).expect("signed");
    let end = good
        .windows(found.len())
        .position(|window| window == found)
        .expect("the SignedData")
        + found.len()
        - 1;
    forged[end] ^= 1;
    assert!(matches!(
        admission::admitted(&forged, &signers),
        Err(Refusal::Damaged(why)) if why.contains("not made with")
    ));
}

#[test]
fn the_certificates_a_running_image_names_are_read_from_its_root_or_refused_saying_where() {
    // Requirement: roadmap M8.51 item 1 -- the anchor is the running
    // image's own, at one path in its /usr; one not there, not read, too
    // large or naming nothing is said with its place. Technique: partition.
    // Oracle: the path the build lays it at.
    let missing = tempfile::tempdir().expect("a directory");
    let refused = admission::signers(missing.path()).expect_err("not there");
    assert!(matches!(refused, Unread::Read { .. }));
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with(&format!(
            "reading {}, the certificates of the keys this system's project signs its images \
             with, which every image of atomos carries: ",
            missing
                .path()
                .join(SIGNERS.trim_start_matches('/'))
                .display()
        )),
        "{said}"
    );
    let garbage = root_naming("no certificate");
    let said = atomos_error::said(&admission::signers(garbage.path()).expect_err("none"));
    assert!(
        said.contains("names no certificate a signature is believed by: "),
        "{said}"
    );
    // Not text, past what a few certificates are.
    let binary = root_naming("");
    std::fs::write(
        binary.path().join(SIGNERS.trim_start_matches('/')),
        [0xffu8; 4],
    )
    .expect("written");
    assert!(matches!(
        admission::signers(binary.path()),
        Err(Unread::Read { .. })
    ));
    let large = root_naming(&"A".repeat((1 << 20) + 1));
    let said = atomos_error::said(&admission::signers(large.path()).expect_err("too large"));
    assert!(
        said.contains("is larger than 1048576 bytes, which no list of certificates is"),
        "{said}"
    );
    assert_eq!(SIGNERS, "/usr/lib/atomos/secure-boot-db.pem");
    assert!(Path::new(SIGNERS).is_absolute());
}

// --- what the firmware makes of an image -----------------------------------

/// One list of `kind` per entry, each `(owner, data)`: as firmware keeps one
/// list per certificate.
fn lists_of(kind: Guid, entries: &[(Guid, Vec<u8>)]) -> Vec<List> {
    entries
        .iter()
        .map(|(owner, data)| List {
            kind,
            header: Vec::new(),
            size: 16 + data.len(),
            signatures: vec![Signature {
                owner: *owner,
                data: data.clone(),
            }],
        })
        .collect()
}

/// The certificate of `key` in DER, as db holds it.
fn enrolled(key: &DbKey) -> Vec<u8> {
    key.certificate.der().expect("DER")
}

/// The first owner every entry below is enrolled by, and a second.
const FIRST: Guid = Guid::stored([0x0a; 16]);
const SECOND: Guid = Guid::stored([0x0b; 16]);

/// Verifies: REQ-TPM-42. Technique: partition over where db and dbx name
/// the image -- by its signer's certificate, first or behind another, by
/// its digest, not at all -- and over the signature. Oracle: specification
/// (edk2's `DxeImageVerificationLib`: dbx's digests, then dbx's
/// certificates, then db's certificates in order, then db's digests).
#[test]
fn the_firmware_s_verdict_is_the_first_entry_of_db_that_verifies_unless_dbx_revokes() {
    let image = signed(uki_saying(&release(VERSION)), &PROJECT);
    let presented = Presented::of(&image).expect("a signed image");
    let (_, hash) =
        atomos_image::signed_data::authenticode_hash(uki_saying(&release(VERSION))).expect("PE");
    assert_eq!(presented.authenticode, hash);
    let digest = presented.authenticode.to_vec();
    let project = enrolled(&PROJECT);
    let another = enrolled(&ANOTHER);
    // The signer's certificate, behind another's and enrolled twice: the
    // first of its two entries.
    let allowed = lists_of(
        X509,
        &[
            (FIRST, another.clone()),
            (SECOND, project.clone()),
            (FIRST, project.clone()),
        ],
    );
    assert_eq!(
        verdict(&presented, &allowed, &[]),
        Ok(Verdict::Verified {
            kind: X509,
            entry: &allowed[1].signatures[0]
        })
    );
    // A certificate verifies before a digest of the image behind it.
    let both = [
        lists_of(SHA256, &[(FIRST, digest.clone())]),
        lists_of(X509, &[(FIRST, project.clone())]),
    ]
    .concat();
    assert_eq!(
        verdict(&presented, &both, &[]),
        Ok(Verdict::Verified {
            kind: X509,
            entry: &both[1].signatures[0]
        })
    );
    // No certificate of db its signer's: its digest, else refused.
    let by_digest = [
        lists_of(X509, &[(FIRST, another.clone())]),
        lists_of(SHA256, &[(SECOND, vec![0x11; 32]), (FIRST, digest.clone())]),
    ]
    .concat();
    assert_eq!(
        verdict(&presented, &by_digest, &[]),
        Ok(Verdict::Verified {
            kind: SHA256,
            entry: &by_digest[2].signatures[0]
        })
    );
    assert_eq!(
        verdict(
            &presented,
            &lists_of(X509, &[(FIRST, another.clone())]),
            &[]
        ),
        Ok(Verdict::Refused(signed_data::Rejection::Unallowed))
    );
    // dbx holding its digest or its signer's certificate revokes it.
    for forbidden in [
        lists_of(SHA256, &[(FIRST, digest.clone())]),
        lists_of(X509, &[(FIRST, another.clone()), (FIRST, project.clone())]),
    ] {
        assert_eq!(
            verdict(&presented, &allowed, &forbidden),
            Ok(Verdict::Refused(signed_data::Rejection::Revoked))
        );
    }
    // An image that carries no signature: db's digest alone verifies it.
    let bare = Presented {
        authenticode: presented.authenticode,
        signature: None,
    };
    assert_eq!(
        verdict(&bare, &allowed, &[]),
        Ok(Verdict::Refused(signed_data::Rejection::Unallowed))
    );
    assert_eq!(
        verdict(&bare, &by_digest, &[]),
        Ok(Verdict::Verified {
            kind: SHA256,
            entry: &by_digest[2].signatures[0]
        })
    );
    assert_eq!(
        verdict(
            &bare,
            &by_digest,
            &lists_of(SHA256, &[(SECOND, digest.clone())])
        ),
        Ok(Verdict::Refused(signed_data::Rejection::Revoked))
    );
    assert!(matches!(
        Presented::of(&uki_saying(&release(VERSION))),
        Err(atomos_image::authenticode::Error::Unsigned)
    ));
}

/// Verifies: REQ-TPM-42. Technique: partition over what the search follows
/// beyond this function. Oracle: specification (edk2's `Pkcs7Verify`
/// builds a chain to a certificate of db; an unsigned image is held to
/// db's digests of every algorithm).
#[test]
fn what_the_firmware_s_search_decides_beyond_atomos_s_signature_is_left_untold() {
    let image = signed(uki_saying(&release(VERSION)), &PROJECT);
    let presented = Presented::of(&image).expect("a signed image");
    let project = enrolled(&PROJECT);
    let renewed = PROJECT.renewed(1_798_761_600).der().expect("DER");
    let allowed = lists_of(X509, &[(FIRST, project.clone())]);
    // A certificate that issued the signer's, before it in db or in dbx.
    let chained = lists_of(X509, &[(FIRST, renewed.clone()), (FIRST, project.clone())]);
    assert_eq!(verdict(&presented, &chained, &[]), Err(Untold::Chained));
    assert_eq!(
        verdict(
            &presented,
            &allowed,
            &lists_of(X509, &[(FIRST, renewed.clone())])
        ),
        Err(Untold::Chained)
    );
    // Behind the signer's own, it is never tried.
    let behind = lists_of(X509, &[(FIRST, project.clone()), (FIRST, renewed)]);
    assert_eq!(
        verdict(&presented, &behind, &[]),
        Ok(Verdict::Verified {
            kind: X509,
            entry: &behind[0].signatures[0]
        })
    );
    // Two signers, the project's and another's, each the one atomos makes.
    let hash = presented.authenticode;
    let (project_der, another_der) = (project.clone(), enrolled(&ANOTHER));
    let two = Draft::new(
        Content::Authenticode(&hash),
        [&*PROJECT, &*ANOTHER]
            .iter()
            .map(|key| cms::Signer {
                identifier: Identifier::of(&key.certificate).expect("named"),
                algorithm: CmsSignature::RsaPkcs1Sha256,
            })
            .collect(),
        &[&project_der, &another_der],
        Attributes::Signed,
    )
    .expect("a draft")
    .sign(&[Key::Private(&PROJECT.key), Key::Private(&ANOTHER.key)])
    .expect("signed twice");
    let twice = Presented {
        signature: Some(two),
        ..presented.clone()
    };
    assert_eq!(verdict(&twice, &allowed, &[]), Err(Untold::Foreign));
    // A signature atomos does not make: changed, or no SignedData at all.
    let mut changed = presented.clone();
    if let Some(signature) = changed.signature.as_mut()
        && let Some(last) = signature.last_mut()
    {
        *last ^= 1;
    }
    for foreign in [
        changed,
        Presented {
            signature: Some(b"no SignedData".to_vec()),
            ..presented.clone()
        },
    ] {
        assert_eq!(verdict(&foreign, &allowed, &[]), Err(Untold::Foreign));
    }
    // A list of a type not judged here: in dbx for any image, in db for one
    // that carries no signature.
    let sha384 = Guid::stored([0x38; 16]);
    let other = lists_of(sha384, &[(FIRST, vec![0x38; 48])]);
    assert_eq!(
        verdict(&presented, &allowed, &other),
        Err(Untold::Unjudged { kind: sha384 })
    );
    let bare = Presented {
        signature: None,
        ..presented.clone()
    };
    assert_eq!(
        verdict(&bare, &other, &[]),
        Err(Untold::Unjudged { kind: sha384 })
    );
    // A signed image is held to db's certificates and its SHA-256 digests
    // alone.
    assert_eq!(
        verdict(&presented, &[allowed, other].concat(), &[]),
        Ok(Verdict::Verified {
            kind: X509,
            entry: &Signature {
                owner: FIRST,
                data: project,
            }
        })
    );
}

/// Verifies: REQ-TPM-42. Technique: partition over why a verdict is left
/// untold. Oracle: specification (each says which part of the firmware's
/// search it does not follow).
#[test]
fn what_is_left_untold_says_which_part_of_the_search_it_is() {
    let sha384 = Guid::stored([0x38; 16]);
    for (untold, said) in [
        (
            Untold::Foreign,
            "its signature is not one atomos makes, and the chains another signature may take \
             are not followed here",
        ),
        (
            Untold::Chained,
            "a certificate of db or dbx issued the certificate that signed it, and whether the \
             firmware's chain ends there is not followed here",
        ),
        (
            Untold::Unjudged { kind: sha384 },
            "db or dbx holds a list of the type 38383838-3838-3838-3838-383838383838 whose \
             entries are not judged here",
        ),
    ] {
        assert_eq!(untold.to_string(), said);
    }
}

// --- held to sbverify ------------------------------------------------------

/// What `sbverify` says of `image` against the certificate of `key`, and
/// whether it believes it.
fn sbverify(image: &[u8], key: &DbKey) -> (bool, String) {
    let scratch = tempfile::Builder::new()
        .prefix("atomos-admission-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let (file, certificate) = (
        scratch.path().join("image.efi"),
        scratch.path().join("db.crt"),
    );
    std::fs::write(&file, image).expect("written");
    std::fs::write(&certificate, key.pem()).expect("written");
    let out = atomos_testkit::run::command("sbverify")
        .arg("--cert")
        .arg(&certificate)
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
#[ignore = "an oracle: needs sbverify, and the mechanism stage runs it"]
fn sbverify_and_the_admission_agree_on_signer_and_damage() {
    // Requirement: roadmap M8.51 -- what is admitted is what firmware that
    // trusts the certificate starts, and what firmware refuses is never
    // admitted. Technique: differential over a partition -- signed by the
    // project's key, by another's, unsigned, a byte of a section changed,
    // the signature's last byte changed. Oracle: sbverify, which checks
    // an Authenticode signature as firmware does (decision 0037).
    let signers = believing(&[&PROJECT]);
    let good = signed(uki_saying(&release(VERSION)), &PROJECT);
    let mut changed = good.clone();
    let at = changed
        .windows(5)
        .position(|window| window == b"quiet")
        .expect("its line");
    changed[at] ^= 1;
    let (_, found) = atomos_image::authenticode::signed(&good).expect("signed");
    let end = good
        .windows(found.len())
        .position(|window| window == found)
        .expect("the SignedData")
        + found.len()
        - 1;
    let mut forged = good.clone();
    forged[end] ^= 1;
    for (name, image, believed) in [
        ("the project's", good, true),
        (
            "another's",
            signed(uki_saying(&release(VERSION)), &ANOTHER),
            false,
        ),
        ("unsigned", uki_saying(&release(VERSION)), false),
        ("changed", changed, false),
        ("forged", forged, false),
    ] {
        let (sbverify_believes, said) = sbverify(&image, &PROJECT);
        assert_eq!(sbverify_believes, believed, "{name}: {said}");
        assert_eq!(
            admission::admitted(&image, &signers).is_ok(),
            believed,
            "{name}"
        );
    }
}
