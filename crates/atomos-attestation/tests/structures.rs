// SPDX-License-Identifier: Apache-2.0

//! The TPM's own structures as the one reader reads them: a public area
//! and its Name, an attestation and its signature, the endorsement key's
//! templates and certificate, and a credential's halves -- each held to
//! TPM 2.0 Part 2's layout and the TCG EK Credential Profile, read back as
//! written, and refused at its first fault, named.

use atomos_attestation::Malformed;
use atomos_attestation::attest::{
    Attest, Attested, CERTIFY, GENERATED, PcrSelection, QUOTE, SESSION_AUDIT, Signature,
};
use atomos_attestation::credential::{self, Unmade};
use atomos_attestation::endorsement::{Template, certificate, differences};
use atomos_attestation::public::{CFB, Kdf, Parameters, Public, Scheme, Symmetric};
use atomos_cryptography::digest::{self, Sha2, TpmDigest};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::public_key::{self, Curve};
use proptest::prelude::*;

/// What a refusal says, past its structure's name.
fn refused<T: std::fmt::Debug>(read: Result<T, Malformed>) -> String {
    read.expect_err("refused").to_string()
}

/// The profile's L-1 and L-2 templates, written out by hand byte for byte
/// from the EK Credential Profile 2.5's B.3.3 and B.3.4: the reference the
/// templates here are held to.
fn profile_bytes(template: Template) -> Vec<u8> {
    let policy_a = [
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7,
        0x24, 0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14,
        0x69, 0xaa,
    ];
    let mut public = Vec::new();
    let rsa = template == Template::Rsa2048;
    public.extend(if rsa { [0x00, 0x01] } else { [0x00, 0x23] });
    public.extend([0x00, 0x0b, 0x00, 0x03, 0x00, 0xb2, 0x00, 0x20]);
    public.extend(policy_a);
    public.extend([0x00, 0x06, 0x00, 0x80, 0x00, 0x43, 0x00, 0x10]);
    if rsa {
        public.extend([0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00]);
        public.extend([0_u8; 256]);
    } else {
        public.extend([0x00, 0x03, 0x00, 0x10]);
        for _ in 0..2 {
            public.extend([0x00, 0x20]);
            public.extend([0_u8; 32]);
        }
    }
    public
}

/// Verifies: REQ-TPM-24. Technique: differential. Oracle: reference (the
/// EK Credential Profile's templates, as written independently by hand).
#[test]
fn the_low_range_templates_are_the_profile_s_byte_for_byte() {
    for template in [Template::Rsa2048, Template::EccP256] {
        assert_eq!(
            template.marshalled(),
            profile_bytes(template),
            "{template:?}"
        );
        assert_eq!(
            Public::read(&profile_bytes(template)).expect("read"),
            template.public()
        );
    }
}

/// Verifies: REQ-TPM-24. Technique: partition. Oracle: specification (the
/// profile's tables 2 and 3 and annex B).
#[test]
fn every_template_is_found_at_its_index_and_says_its_range_s_authorisation() {
    let expected = [
        (Template::EccP384, "H-3", 0x01c0_0016, true, None),
        (
            Template::EccP256,
            "L-2",
            0x01c0_000a,
            false,
            Some((0x01c0_000b, 0x01c0_000c)),
        ),
        (
            Template::Rsa2048,
            "L-1",
            0x01c0_0002,
            false,
            Some((0x01c0_0003, 0x01c0_0004)),
        ),
        (Template::Rsa3072, "H-6", 0x01c0_001c, true, None),
        (Template::Rsa4096, "H-7", 0x01c0_001e, true, None),
    ];
    for (template, label, index, password, low) in expected {
        assert_eq!(template.label(), label);
        assert_eq!(template.certificate_index(), index);
        assert_eq!(Template::at(index), Some(template));
        assert_eq!(template.user_with_auth(), password);
        assert_eq!(template.nonce_and_template_indices(), low);
        let public = template.public();
        // userWithAuth is bit 6; the rest of every template's attributes
        // are fixedTPM, fixedParent, sensitiveDataOrigin, adminWithPolicy,
        // restricted and decrypt.
        assert_eq!(public.attributes & !(1 << 6), 0x0003_00b2, "{label}");
        assert_eq!(public.attributes & (1 << 6) != 0, password, "{label}");
        assert_eq!(
            Public::read(&public.marshalled().expect("bytes")).expect("read"),
            public
        );
    }
    assert_eq!(
        Template::ALL.map(Template::label),
        ["H-3", "L-2", "L-1", "H-6", "H-7"]
    );
    assert_eq!(Template::at(0x01c0_0012), None, "H-1 is not offered");
    // A key made from a template is of it, whatever its unique field holds.
    for template in Template::ALL {
        let made = Template::with_nonce(&template.public(), &[0xa5; 32]);
        assert_eq!(Template::of(&made), Some(template));
    }
    let mut signing = Template::EccP256.public();
    signing.attributes |= 1 << 18;
    assert_eq!(Template::of(&signing), None);
    assert_eq!(
        Template::of(&Public::read(&keyed_hash()).expect("read")),
        None
    );
    let h3 = Template::EccP384.public();
    assert_eq!(h3.name_hash, Sha2::Sha384);
    assert!(matches!(
        h3.parameters,
        Parameters::Ecc { symmetric: Symmetric::Aes { bits: 256, mode: CFB }, curve: 0x0004, ref x, ref y, .. }
            if x.is_empty() && y.is_empty()
    ));
}

/// Verifies: REQ-TPM-24. Technique: boundary. Oracle: specification (the
/// profile's §2.2.1.5.1: the nonce fills the unique field, noughts after).
#[test]
fn a_low_range_nonce_fills_the_unique_field_and_one_too_long_leaves_it() {
    let rsa = Template::with_nonce(&Template::Rsa2048.public(), &[7; 4]);
    let Parameters::Rsa { modulus, .. } = &rsa.parameters else {
        panic!("RSA");
    };
    assert_eq!(&modulus[..4], [7; 4]);
    assert_eq!(modulus.len(), 256);
    assert!(modulus[4..].iter().all(|byte| *byte == 0));
    let ecc = Template::with_nonce(&Template::EccP256.public(), &[9; 32]);
    let Parameters::Ecc { x, y, .. } = &ecc.parameters else {
        panic!("ECC");
    };
    assert_eq!((x.as_slice(), y.as_slice()), (&[9; 32][..], &[0; 32][..]));
    assert_eq!(
        Template::with_nonce(&Template::EccP256.public(), &[9; 33]),
        Template::EccP256.public()
    );
    assert_eq!(
        Template::with_nonce(&Template::Rsa2048.public(), &[9; 257]),
        Template::Rsa2048.public()
    );
    let keyed = Public::read(&keyed_hash()).expect("read");
    assert_eq!(Template::with_nonce(&keyed, &[1]), keyed);
}

/// Verifies: REQ-TPM-24. Technique: partition. Oracle: specification (TPM
/// 2.0 Part 3, §24.1: a primary's area is its template's, the unique field
/// filled with its public key). Each field but the unique one is named
/// where it differs, each alone and several together.
#[test]
fn a_key_differs_from_its_template_by_every_field_but_the_unique_one() {
    for template in Template::ALL {
        let asked = template.public();
        let made = Template::with_nonce(&asked, &[0x5a; 32]);
        assert_eq!(
            differences(&made, &asked),
            Vec::<&str>::new(),
            "{template:?}"
        );
        let mut name = made.clone();
        name.name_hash = if asked.name_hash == Sha2::Sha256 {
            Sha2::Sha384
        } else {
            Sha2::Sha256
        };
        let mut attributes = made.clone();
        attributes.attributes ^= 1 << 6;
        let mut policy = made.clone();
        policy.policy.clear();
        let mut parameters = made.clone();
        match &mut parameters.parameters {
            Parameters::Rsa { bits, .. } => *bits = 1024,
            Parameters::Ecc { curve, .. } => *curve = 0x0005,
            Parameters::KeyedHash { .. } | Parameters::SymmetricCipher { .. } => {
                panic!("an endorsement template is RSA or ECC")
            }
        }
        for (other, field) in [
            (name, "nameAlg"),
            (attributes, "objectAttributes"),
            (policy, "authPolicy"),
            (parameters, "parameters"),
        ] {
            assert_eq!(differences(&other, &asked), [field], "{template:?}");
        }
    }
    // A sealed object's area, named by SHA-256 as L-2 is: every other
    // field differs.
    let keyed = Public::read(&keyed_hash()).expect("read");
    assert_eq!(
        differences(&keyed, &Template::EccP256.public()),
        ["objectAttributes", "authPolicy", "parameters"]
    );
}

/// A keyed hash's public area: a sealed data object's, of no scheme.
fn keyed_hash() -> Vec<u8> {
    let mut bytes = vec![0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x04, 0x12, 0x00, 0x00];
    bytes.extend([0x00, 0x10, 0x00, 0x20]);
    bytes.extend([5; 32]);
    bytes
}

/// Verifies: REQ-TPM-28. Technique: partition. Oracle: specification (TPM
/// 2.0 Part 1, §16: a Name is the name algorithm and its digest of the
/// marshalled area).
#[test]
fn a_public_area_is_named_by_its_algorithm_and_digest_and_written_back_as_read() {
    let bytes = keyed_hash();
    let public = Public::read(&bytes).expect("read");
    assert_eq!(public.marshalled(), Ok(bytes.clone()));
    let mut name = vec![0x00, 0x0b];
    name.extend(digest::tpm(Sha2::Sha256, TpmDigest::Name, &bytes));
    assert_eq!(public.name(), Ok(name));
    let sized = public.marshalled_sized().expect("bytes");
    assert_eq!(
        &sized[..2],
        &u16::try_from(bytes.len()).expect("short").to_be_bytes()
    );
    assert_eq!(Public::read_sized(&sized).expect("read"), public);
    let h3 = Template::EccP384.public();
    let h3_name = h3.name().expect("a Name");
    assert_eq!(&h3_name[..2], [0x00, 0x0c]);
    assert_eq!(h3_name.len(), 2 + 48);
    // A symmetric cipher's key, an XOR-scheme keyed hash, an ECC key with a
    // KDF and ECDAA, and an RSA key of RSAES: each written back as read.
    let mut cipher = vec![0x00, 0x25, 0x00, 0x0d, 0, 0, 0, 0, 0x00, 0x00];
    cipher.extend([0x00, 0x06, 0x01, 0x00, 0x00, 0x40, 0x00, 0x00]);
    let mut xor = vec![0x00, 0x08, 0x00, 0x0b, 0, 0, 0, 0, 0x00, 0x00];
    xor.extend([0x00, 0x0a, 0x00, 0x0b, 0x00, 0x22, 0x00, 0x00]);
    let mut hmac = vec![0x00, 0x08, 0x00, 0x0b, 0, 0, 0, 0, 0x00, 0x00];
    hmac.extend([0x00, 0x05, 0x00, 0x0c, 0x00, 0x00]);
    let mut ecdaa = vec![0x00, 0x23, 0x00, 0x0b, 0, 0, 0, 0, 0x00, 0x00];
    ecdaa.extend([0x00, 0x10, 0x00, 0x1a, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x03]);
    ecdaa.extend([0x00, 0x20, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00]);
    let mut rsaes = vec![0x00, 0x01, 0x00, 0x0b, 0, 0, 0, 0, 0x00, 0x00];
    rsaes.extend([0x00, 0x10, 0x00, 0x15, 0x08, 0x00, 0, 0, 0, 3, 0x00, 0x00]);
    for bytes in [cipher, xor, hmac, ecdaa, rsaes] {
        let public = Public::read(&bytes).expect("read");
        assert_eq!(public.marshalled(), Ok(bytes), "{public:?}");
    }
}

/// Verifies: REQ-TPM-28. Technique: boundary. Oracle: specification (TPM
/// 2.0 Part 2, §12.2.4 and the unions of §11.2).
#[test]
fn a_public_area_is_refused_at_its_first_fault_named() {
    let base = keyed_hash();
    let with = |at: usize, value: &[u8]| {
        let mut bytes = base.clone();
        bytes[at..at + value.len()].copy_from_slice(value);
        bytes
    };
    let cases: [(Vec<u8>, &str); 9] = [
        (
            with(0, &[0x00, 0x02]),
            "at byte 2, its type 0x0002 is no object's",
        ),
        (
            with(2, &[0x00, 0x04]),
            "at byte 4, its name algorithm 0x0004 is none of SHA-256, SHA-384 and SHA-512",
        ),
        (
            with(8, &[0x00, 0x41]),
            "at byte 8, its policy says 65 bytes, more than the 64 it holds",
        ),
        (
            with(10, &[0x00, 0x18]),
            "at byte 12, its scheme 0x0018 is none",
        ),
        (
            with(10, &[0x00, 0x05, 0x00, 0x99]),
            "at byte 14, its scheme's digest 0x0099 is no digest",
        ),
        (
            [base.clone(), vec![0]].concat(),
            "at byte 46, 1 bytes follow the structure",
        ),
        (
            base[..20].to_vec(),
            "at byte 14, its unique digest would take 32 bytes, and 6 are left",
        ),
        (
            [
                vec![0x00, 0x25, 0x00, 0x0b, 0, 0, 0, 0, 0, 0, 0x00, 0x13],
                vec![0; 34],
            ]
            .concat(),
            "at byte 12, its symmetric algorithm 0x0013 is not AES",
        ),
        (
            [
                vec![
                    0x00, 0x25, 0x00, 0x0b, 0, 0, 0, 0, 0, 0, 0x00, 0x06, 0x00, 0x40,
                ],
                vec![0; 34],
            ]
            .concat(),
            "at byte 14, AES of 64 bits is none",
        ),
    ];
    for (bytes, said) in cases {
        assert_eq!(
            refused(Public::read(&bytes)),
            format!("not a TPMT_PUBLIC: {said}")
        );
    }
}

/// Verifies: REQ-TPM-28. Technique: boundary. Oracle: specification (TPM
/// 2.0 Part 2, §11.1.7 and §11.2.3.2: a mode and a KDF of the TCG's, and the
/// structure's largest size).
#[test]
fn a_public_area_s_mode_kdf_and_size_are_refused_where_they_are_none() {
    let mode = [
        vec![
            0x00, 0x25, 0x00, 0x0b, 0, 0, 0, 0, 0, 0, 0x00, 0x06, 0x00, 0x80, 0x00, 0x99,
        ],
        vec![0; 2],
    ]
    .concat();
    assert_eq!(
        refused(Public::read(&mode)),
        "not a TPMT_PUBLIC: at byte 16, the mode 0x0099 is none"
    );
    let kdf = [
        vec![
            0x00, 0x23, 0x00, 0x0b, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00,
            0x99,
        ],
        vec![0; 4],
    ]
    .concat();
    assert_eq!(
        refused(Public::read(&kdf)),
        "not a TPMT_PUBLIC: at byte 18, its KDF 0x0099 is none"
    );
    let xor_kdf = [
        vec![
            0x00, 0x08, 0x00, 0x0b, 0, 0, 0, 0, 0, 0, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x99,
        ],
        vec![0; 2],
    ]
    .concat();
    assert_eq!(
        refused(Public::read(&xor_kdf)),
        "not a TPMT_PUBLIC: at byte 16, its scheme's KDF 0x0099 is none"
    );
    assert_eq!(
        refused(Public::read(&[0; 1025])),
        "not a TPMT_PUBLIC: at byte 0, 1025 bytes, more than 1024"
    );
    assert_eq!(
        refused(Public::read_sized(&[0x00, 0x05, 1, 2, 3, 4, 5, 6])),
        "not a TPM2B_PUBLIC: at byte 7, 1 bytes follow the structure"
    );
}

/// Verifies: REQ-TPM-28. Technique: partition. Oracle: reference (OpenSSL
/// reads the key a public area holds as a certificate would hold it).
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn a_public_area_s_key_is_the_subject_public_key_info_any_verifier_takes() {
    let private = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let spki = private.public().expect("public").der().expect("DER");
    let ecc = ecc_area(&spki);
    assert_eq!(ecc.subject_public_key_info().expect("a key"), spki);
    assert_eq!(ecc.point().map(|(curve, _, _)| curve), Some(Curve::P384));
    let rsa = PrivateKey::made(KeyKind::probe(Kind::Rsa(
        atomos_cryptography::key::RsaBits::B2048,
    )))
    .expect("a key");
    let rsa_public = rsa.public().expect("public");
    let (modulus, _) = rsa_public.rsa_components().expect("RSA");
    let area = Public {
        name_hash: Sha2::Sha256,
        attributes: 0,
        policy: Vec::new(),
        parameters: Parameters::Rsa {
            symmetric: Symmetric::Null,
            scheme: Scheme::Null,
            bits: 2048,
            exponent: 0,
            modulus,
        },
    };
    assert_eq!(
        area.subject_public_key_info().expect("a key"),
        rsa_public.der().expect("DER")
    );
    // An ECDSA key's area -- a scheme with its digest -- reads as written.
    assert_eq!(
        Public::read(&ecc.marshalled().expect("bytes")).expect("read"),
        ecc
    );
    // A template's empty modulus is no key, nor one byte short of its size.
    for short in [0, 255] {
        let template = Public {
            parameters: Parameters::Rsa {
                symmetric: Symmetric::Null,
                scheme: Scheme::Null,
                bits: 2048,
                exponent: 3,
                modulus: vec![0xff; short],
            },
            ..Template::Rsa2048.public()
        };
        assert_eq!(
            template
                .subject_public_key_info()
                .map_err(|refused| refused.fault),
            Err(format!(
                "its modulus is {short} bytes, not the 2048 bits it names"
            ))
        );
    }
    for unfit in [
        Public::read(&keyed_hash()).expect("read"),
        Template::EccP384.public(),
        Public {
            parameters: Parameters::Ecc {
                symmetric: Symmetric::Null,
                scheme: Scheme::Null,
                curve: 0x0005,
                kdf: Kdf::Null,
                x: vec![1],
                y: vec![1],
            },
            ..Template::EccP256.public()
        },
    ] {
        assert!(unfit.subject_public_key_info().is_err(), "{unfit:?}");
    }
}

/// An ECC attestation key's public area of `spki`: ECDSA with the curve's
/// digest, restricted, signing.
fn ecc_area(spki: &[u8]) -> Public {
    let (x, y) = public_key::ecc_point(Curve::P384, spki).expect("a point");
    Public {
        name_hash: Sha2::Sha256,
        attributes: 0x0005_0472,
        policy: Vec::new(),
        parameters: Parameters::Ecc {
            symmetric: Symmetric::Null,
            scheme: Scheme::Hashed {
                algorithm: 0x0018,
                hash: 0x000c,
            },
            curve: 0x0004,
            kdf: Kdf::Null,
            x,
            y,
        },
    }
}

/// A `TPMS_ATTEST` of `kind` with `attested` after its common fields.
fn attest(kind: u16, attested: &[u8]) -> Vec<u8> {
    let mut bytes = GENERATED.to_be_bytes().to_vec();
    bytes.extend(kind.to_be_bytes());
    bytes.extend([0x00, 0x03, 0x00, 0x0b, 0xaa]);
    bytes.extend([0x00, 0x02, 0x12, 0x34]);
    bytes.extend(7_u64.to_be_bytes());
    bytes.extend(3_u32.to_be_bytes());
    bytes.extend(1_u32.to_be_bytes());
    bytes.push(1);
    bytes.extend(9_u64.to_be_bytes());
    bytes.extend(attested);
    bytes
}

/// A quote's union: one bank, SHA-256, PCR 7 and 11, and a digest.
fn quote_info() -> Vec<u8> {
    let mut bytes = 1_u32.to_be_bytes().to_vec();
    bytes.extend([0x00, 0x0b, 0x03, 0x80, 0x08, 0x00]);
    bytes.extend([0x00, 0x20]);
    bytes.extend([6; 32]);
    bytes
}

/// Verifies: REQ-TPM-28. Technique: partition. Oracle: specification (TPM
/// 2.0 Part 2, §10.12.12 and the union of `TPMU_ATTEST`).
#[test]
fn a_quote_a_certification_and_a_session_audit_are_read_field_by_field() {
    let read = Attest::read(&attest(QUOTE, &quote_info())).expect("a quote");
    assert_eq!(read.qualified_signer, [0x00, 0x0b, 0xaa]);
    assert_eq!(read.extra_data, [0x12, 0x34]);
    assert_eq!(
        (
            read.clock.clock,
            read.clock.reset_count,
            read.clock.restart_count,
            read.clock.safe
        ),
        (7, 3, 1, true)
    );
    assert_eq!(read.firmware_version, 9);
    let Attested::Quote { selection, digest } = &read.attested else {
        panic!("a quote");
    };
    assert_eq!(selection, &[PcrSelection::of(0x000b, &[7, 11])]);
    assert_eq!(selection[0].pcrs(), [7, 11]);
    assert_eq!(digest, &[6; 32]);
    assert_eq!(PcrSelection::of(0x000b, &[0, 23, 24]).bitmap, [1, 0, 0x80]);
    let certify = [0x00, 0x02, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x0b, 0x01];
    let read = Attest::read(&attest(CERTIFY, &certify)).expect("a certification");
    assert_eq!(
        read.attested,
        Attested::Certify {
            name: vec![0x00, 0x0b],
            qualified_name: vec![0x00, 0x0b, 0x01],
        }
    );
    let read = Attest::read(&attest(SESSION_AUDIT, &[0, 0x00, 0x01, 0xee])).expect("an audit");
    assert_eq!(
        read.attested,
        Attested::SessionAudit {
            exclusive: false,
            digest: vec![0xee],
        }
    );
    // An exclusive audit, and a clock that went back since it was last said.
    let mut exclusive = attest(SESSION_AUDIT, &[1, 0x00, 0x01, 0xee]);
    exclusive[31] = 0;
    let read = Attest::read(&exclusive).expect("an audit");
    assert!(!read.clock.safe);
    assert!(matches!(
        read.attested,
        Attested::SessionAudit {
            exclusive: true,
            ..
        }
    ));
    let bytes = attest(QUOTE, &quote_info());
    let sized = [
        &u16::try_from(bytes.len()).expect("short").to_be_bytes()[..],
        &bytes,
    ]
    .concat();
    let (read, inner) = Attest::read_sized(&sized).expect("a TPM2B_ATTEST");
    assert_eq!(inner, bytes);
    assert_eq!(read, Attest::read(&bytes).expect("read"));
}

/// Verifies: REQ-TPM-28. Technique: boundary. Oracle: specification (the device
/// identity's reader checks, as proposed for M18.4: the magic before anything;
/// TPM 2.0 Part 2's limits).
#[test]
fn an_attestation_is_refused_at_its_first_fault_named() {
    let quote = attest(QUOTE, &quote_info());
    let with = |at: usize, value: &[u8]| {
        let mut bytes = quote.clone();
        bytes[at..at + value.len()].copy_from_slice(value);
        bytes
    };
    let cases: [(Vec<u8>, &str); 7] = [
        (
            with(0, &[0xff, 0x54, 0x43, 0x48]),
            "at byte 4, its magic is 0xff544348, not TPM_GENERATED_VALUE: the TPM did not make it",
        ),
        (
            with(4, &[0x80, 0x14]),
            "at byte 6, its type 0x8014 is none of a quote, a certification and a session audit",
        ),
        (with(31, &[2]), "at byte 32, its safe flag is 2"),
        (with(40, &[0, 0, 0, 17]), "at byte 44, 17 banks selected"),
        (with(46, &[5]), "at byte 47, a bitmap of 5 bytes"),
        (
            [quote.clone(), vec![0]].concat(),
            "at byte 84, 1 bytes follow the structure",
        ),
        (
            quote[..60].to_vec(),
            "at byte 52, the PCRs' digest would take 32 bytes, and 8 are left",
        ),
    ];
    for (bytes, said) in cases {
        assert_eq!(
            refused(Attest::read(&bytes)),
            format!("not a TPMS_ATTEST: {said}")
        );
    }
    assert_eq!(
        refused(Attest::read(&attest(SESSION_AUDIT, &[2, 0, 0]))),
        "not a TPMS_ATTEST: at byte 41, its exclusive flag is 2"
    );
    assert_eq!(
        refused(Attest::read(&[0; 1025])),
        "not a TPMS_ATTEST: at byte 0, 1025 bytes, more than 1024"
    );
    assert!(Attest::read_sized(&[0x00, 0x01, 0x00, 0x00]).is_err());
}

/// Verifies: REQ-TPM-28. Technique: partition. Oracle: reference (OpenSSL
/// signs; TPM 2.0 Part 2, §11.3.4's `TPMT_SIGNATURE`).
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn a_signature_verifies_over_the_bytes_signed_by_the_signer_s_curve_digest_alone() {
    let private = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let signer = ecc_area(&private.public().expect("public").der().expect("DER"));
    let attested = attest(QUOTE, &quote_info());
    let (r, s) =
        public_key::ecdsa_integers(&private.sign(&attested).expect("signed")).expect("DER");
    let mut bytes = vec![0x00, 0x18, 0x00, 0x0c];
    for integer in [&r, &s] {
        bytes.extend(u16::try_from(integer.len()).expect("short").to_be_bytes());
        bytes.extend(integer.iter());
    }
    let signature = Signature::read(&bytes).expect("a signature");
    assert_eq!(
        (signature.hash, &signature.r, &signature.s),
        (0x000c, &r, &s)
    );
    assert!(signature.verifies(&signer, &attested));
    let mut altered = attested.clone();
    altered[13] ^= 1;
    assert!(
        !signature.verifies(&signer, &altered),
        "the qualifying data altered"
    );
    let other = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    assert!(!signature.verifies(
        &ecc_area(&other.public().expect("public").der().expect("DER")),
        &attested
    ));
    let named_otherwise = Signature {
        hash: 0x000b,
        ..signature.clone()
    };
    assert!(
        !named_otherwise.verifies(&signer, &attested),
        "a digest not the curve's"
    );
    // An unrestricted key of the same point -- one that signs any digest
    // -- and one that decrypts too are no attestation key.
    for attributes in [0x0004_0472, 0x0007_0472] {
        let unfit = Public {
            attributes,
            ..signer.clone()
        };
        assert!(!signature.verifies(&unfit, &attested), "{attributes:#x}");
    }
    let rsa_signer = Public {
        attributes: 0x0005_0472,
        ..Template::Rsa2048.public()
    };
    assert!(!signature.verifies(&rsa_signer, &attested), "an RSA signer");
    assert!(
        !signature.verifies(&Template::Rsa2048.public(), &attested),
        "no ECC signer"
    );
    let zero = Signature {
        r: vec![0],
        ..signature.clone()
    };
    assert!(!zero.verifies(&signer, &attested), "a zero integer");
    let mut p256 = signer.clone();
    if let Parameters::Ecc { curve, x, y, .. } = &mut p256.parameters {
        *curve = 0x0003;
        x.truncate(32);
        y.truncate(32);
    }
    assert!(
        !Signature {
            hash: 0x000b,
            ..signature.clone()
        }
        .verifies(&p256, &attested),
        "no point of P-256"
    );
    assert_eq!(
        refused(Signature::read(&[0x00, 0x14, 0x00, 0x0b, 0x00, 0x00])),
        "not a TPMT_SIGNATURE: at byte 2, its scheme 0x0014 is not ECDSA, which atomos's attestation keys sign by"
    );
    assert!(Signature::read(&[bytes.clone(), vec![0]].concat()).is_err());
}

/// Verifies: REQ-TPM-24. Technique: boundary. Oracle: specification
/// (ITU-T X.690 §8.1.3: a SEQUENCE's length, short and long).
#[test]
fn a_certificate_is_cut_from_its_index_s_padding_by_its_own_length() {
    let short = [0x30, 0x02, 0xaa, 0xbb, 0xff, 0xff];
    assert_eq!(certificate(&short).expect("read"), &short[..4]);
    let mut long = vec![0x30, 0x82, 0x01, 0x00];
    long.extend([0x11; 256]);
    long.extend([0; 7]);
    assert_eq!(certificate(&long).expect("read").len(), 4 + 256);
    for (bytes, said) in [
        (vec![0x31, 0x00], "at byte 1, its tag 0x31 is no SEQUENCE's"),
        (vec![0x30, 0x80], "at byte 2, a length of 0 octets"),
        (
            vec![0x30, 0x85, 0, 0, 0, 0, 1],
            "at byte 2, a length of 5 octets",
        ),
        (
            vec![0x30, 0x03, 1],
            "at byte 2, its contents would take 3 bytes, and 1 are left",
        ),
        (
            vec![],
            "at byte 0, its tag would take 1 bytes, and 0 are left",
        ),
    ] {
        assert_eq!(
            refused(certificate(&bytes)),
            format!("not a EK certificate: {said}")
        );
    }
}

/// The profile's RSA template `template` (L-1, H-6, H-7) as a key of it:
/// the modulus of a key of its size, `bits`, made here, the exponent left
/// nought.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn rsa_endorsement(template: Template, bits: RsaBits) -> Public {
    let (modulus, _) = PrivateKey::made(KeyKind::probe(Kind::Rsa(bits)))
        .and_then(|key| key.public())
        .expect("a key")
        .rsa_components()
        .expect("RSA");
    let mut endorsement = template.public();
    if let Parameters::Rsa { modulus: kept, .. } = &mut endorsement.parameters {
        *kept = modulus;
    }
    endorsement
}

/// Verifies: REQ-TPM-26. Technique: partition. Oracle: specification (TPM
/// 2.0 Part 2, §11.4.6's `TPM2B_ID_OBJECT` and §11.4.33's
/// `TPM2B_ENCRYPTED_SECRET`: an ECC key's point, an RSA key's OAEP
/// ciphertext as long as its modulus).
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn a_credential_is_made_for_an_ecc_or_rsa_storage_key_and_marshalled_as_the_tpm_takes_it() {
    let private = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let mut endorsement = Template::EccP384.public();
    if let Parameters::Ecc { x, y, .. } = &mut endorsement.parameters {
        (*x, *y) = public_key::ecc_point(
            Curve::P384,
            &private.public().expect("public").der().expect("DER"),
        )
        .expect("a point");
    }
    let name = [0x00, 0x0b, 1, 2, 3];
    let made = credential::make(&endorsement, &name, &[4; 48]).expect("made");
    let (blob, encrypted) = credential::halves(&made.blob, &made.encrypted).expect("halves");
    // The HMAC of SHA-384 as a TPM2B, then the credential's TPM2B encrypted.
    assert_eq!(&blob[..2], [0x00, 48]);
    assert_eq!(blob.len(), 2 + 48 + 2 + 48);
    // The ephemeral point: two coordinates of P-384, each a TPM2B.
    assert_eq!(encrypted.len(), 2 * (2 + 48));
    assert!(
        credential::make(&endorsement, &name, &[4; 49]).is_err(),
        "longer than a digest"
    );
    let refusal = |public: &Public| match credential::make(public, &name, &[1]) {
        Err(Unmade::Endorsement(why)) => why,
        other => panic!("refused for the endorsement key: {other:?}"),
    };
    // The profile's RSA keys: L-1 under SHA-256, H-6 and H-7 under
    // SHA-384, each credential's encrypted seed as long as the modulus.
    for (template, size, bits, digest) in [
        (Template::Rsa2048, RsaBits::B2048, 2048, 32),
        (Template::Rsa3072, RsaBits::B3072, 3072, 48),
        (Template::Rsa4096, RsaBits::B4096, 4096, 48),
    ] {
        let rsa = rsa_endorsement(template, size);
        let made = credential::make(&rsa, &name, &[5; 16]).expect("made");
        let (blob, encrypted) = credential::halves(&made.blob, &made.encrypted).expect("halves");
        assert_eq!(blob.len(), 2 + digest + 2 + 16, "{template:?}");
        assert_eq!(encrypted.len(), bits / 8, "{template:?}");
        assert!(credential::make(&rsa, &name, &vec![5; digest + 1]).is_err());
    }
    let mut p521 = endorsement.clone();
    if let Parameters::Ecc { curve, .. } = &mut p521.parameters {
        *curve = 0x0005;
    }
    assert_eq!(
        refusal(&p521),
        "it is an ECC key on a curve other than P-256 and P-384"
    );
    assert_eq!(
        refusal(&Public {
            attributes: 0,
            ..endorsement.clone()
        }),
        "it is no restricted decryption key"
    );
    let mut cbc = endorsement.clone();
    if let Parameters::Ecc { symmetric, .. } = &mut cbc.parameters {
        *symmetric = Symmetric::Aes {
            bits: 256,
            mode: 0x0042,
        };
    }
    assert_eq!(
        refusal(&cbc),
        "its symmetric definition is neither AES-128 nor AES-256 in CFB mode"
    );
    let keyed = Public {
        attributes: 0x0003_0000,
        ..Public::read(&keyed_hash()).expect("read")
    };
    assert_eq!(refusal(&keyed), "it is no asymmetric key");
    assert!(matches!(
        credential::make(&endorsement, &[], &[1]),
        Err(Unmade::Refused(_))
    ));
    assert!(credential::halves(&[0x00, 0x01], &made.encrypted).is_err());
    assert!(credential::halves(&made.blob, &[0x00]).is_err());
}

/// Verifies: REQ-TPM-26. Technique: boundary. Oracle: specification (the EK
/// Credential Profile's RSA templates: 2048, 3072 and 4096 bits, the
/// exponent 65537, the unique field a template leaves noughts or empty).
#[test]
fn an_rsa_template_or_key_of_another_size_or_exponent_is_refused_before_the_cryptography() {
    let name = [0x00, 0x0b, 1, 2, 3];
    let refusal = |public: &Public| match credential::make(public, &name, &[1]) {
        Err(Unmade::Endorsement(why)) => why,
        other => panic!("refused for the endorsement key: {other:?}"),
    };
    // L-1's template leaves its modulus noughts, the high range's empty:
    // as long as its size but a smaller key's, and of no size.
    for template in [Template::Rsa2048, Template::Rsa3072] {
        assert_eq!(
            refusal(&template.public()),
            "its modulus is not of the size it names: a template's, no key's",
            "{template:?}"
        );
    }
    let l1 = rsa_endorsement(Template::Rsa2048, RsaBits::B2048);
    // A key's modulus a byte short of the size it names, its top bit set.
    let mut short = l1.clone();
    if let Parameters::Rsa { modulus, .. } = &mut short.parameters {
        modulus.truncate(255);
    }
    assert_eq!(
        refusal(&short),
        "its modulus is not of the size it names: a template's, no key's"
    );
    let mut rsa1024 = l1.clone();
    if let Parameters::Rsa { bits, modulus, .. } = &mut rsa1024.parameters {
        *bits = 1024;
        modulus.truncate(128);
    }
    assert_eq!(
        refusal(&rsa1024),
        "it is an RSA key of another size than 2048, 3072 and 4096 bits"
    );
    for odd in [3, 65_535, 65_539] {
        let mut other = l1.clone();
        if let Parameters::Rsa { exponent, .. } = &mut other.parameters {
            *exponent = odd;
        }
        assert_eq!(
            refusal(&other),
            "it is an RSA key of another public exponent than 65537",
            "{odd}"
        );
    }
    // Nought and 65537 spelled out are the same exponent.
    let mut spelled = l1.clone();
    if let Parameters::Rsa { exponent, .. } = &mut spelled.parameters {
        *exponent = 65_537;
    }
    assert!(credential::make(&spelled, &name, &[1]).is_ok());
    assert!(credential::make(&l1, &name, &[1]).is_ok());
}

/// Verifies: REQ-TPM-28. Technique: boundary. Oracle: specification (TPM
/// 2.0 Part 2, §10.4.2 and §12.2.4: an `authPolicy` is a `TPM2B_DIGEST`, at
/// most the largest digest, and a keyed hash's scheme its own union's).
/// Breakers: a policy one byte longer, and an HMAC scheme named by XOR's
/// identifier, whose bytes read back as another area.
#[test]
fn an_area_whose_bytes_would_not_read_back_has_neither_bytes_nor_a_name() {
    let mut public = Template::EccP384.public();
    public.policy = vec![7; 64];
    let written = public.marshalled().expect("bytes");
    assert_eq!(Public::read(&written), Ok(public.clone()));
    assert_eq!(public.name().map(|name| name.len()), Ok(2 + 48));
    public.policy.push(7);
    let longer =
        "not a TPMT_PUBLIC: at byte 8, its policy says 65 bytes, more than the 64 it holds";
    assert_eq!(
        public.marshalled().map_err(|refused| refused.to_string()),
        Err(longer.to_owned())
    );
    assert_eq!(
        public.name().map_err(|refused| refused.to_string()),
        Err(longer.to_owned())
    );
    assert_eq!(
        public
            .marshalled_sized()
            .map_err(|refused| refused.to_string()),
        Err(longer.to_owned())
    );
    // XOR's identifier, its digest, then a unique field whose size reads as
    // a KDF's identifier (0x0020): the bytes are an XOR scheme's area.
    let mut unique = vec![0x00, 0x1e];
    unique.extend([5; 30]);
    let misnamed = Public {
        parameters: Parameters::KeyedHash {
            scheme: Scheme::Hashed {
                algorithm: 0x000a,
                hash: 0x000b,
            },
            unique,
        },
        ..Public::read(&keyed_hash()).expect("read")
    };
    assert_eq!(
        misnamed.marshalled().map_err(|refused| refused.to_string()),
        Err(
            "not a TPMT_PUBLIC: at byte 0, its fields write bytes that read back as another area"
                .to_owned()
        )
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TPM-28. Technique: property. Oracle: relation. Any
    /// bytes are read or refused, and what reads is written back as read.
    #[test]
    fn any_bytes_read_as_a_public_area_are_written_back_as_read(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(public) = Public::read(&bytes) {
            prop_assert_eq!(public.marshalled(), Ok(bytes));
        }
    }

    /// Verifies: REQ-TPM-28. Technique: property. Oracle: invariant. Any
    /// bytes after a valid magic are read or refused, never more.
    #[test]
    fn any_bytes_read_as_an_attestation_are_read_or_refused(tail in proptest::collection::vec(any::<u8>(), 0..200), kind in prop_oneof![Just(QUOTE), Just(CERTIFY), Just(SESSION_AUDIT)]) {
        let mut bytes = GENERATED.to_be_bytes().to_vec();
        bytes.extend(kind.to_be_bytes());
        bytes.extend(tail);
        let _read = Attest::read(&bytes);
    }

    /// Verifies: REQ-TPM-24. Technique: property. Oracle: invariant. A
    /// certificate read is a prefix of what its index holds.
    #[test]
    fn a_certificate_read_is_a_prefix_of_its_index(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(read) = certificate(&bytes) {
            prop_assert!(bytes.starts_with(read));
        }
    }
}
