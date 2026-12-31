// SPDX-License-Identifier: Apache-2.0
//
// Written for atomos: property tests of the certificate readers of
// atomos-openssl's x509 module, adopted from rust-openssl 0.10.83 (this
// crate's ATTRIBUTION.md).

//! The certificate readers on any input: DER and PEM read from arbitrary
//! bytes never panic, a certificate read and written as DER reads back to
//! the same DER, and one read from changed DER holds every required field
//! (OS-10); the purposes of its extended key usage read as they were
//! written; whether it is an authority's, by its basic constraints; and
//! every object of the crate is shared between threads (OS-9).

use atomos_openssl::asn1::{Asn1Integer, Asn1Object, Asn1ObjectRef, Asn1Time};
use atomos_openssl::bn::BigNum;
use atomos_openssl::ec::EcGroup;
use atomos_openssl::error::Refusal;
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{PKey, PKeyRef, Private};
use atomos_openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, SubjectAlternativeName};
use atomos_openssl::x509::{X509, X509Extension, X509NameBuilder, X509Ref};
use proptest::prelude::*;

/// The first and the last second OpenSSL holds as a time: 0000-01-01 and
/// 9999-12-31T23:59:59Z.
const SECONDS: std::ops::RangeInclusive<i64> = -62_167_219_200..=253_402_300_799;

fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
    PKey::generate_ec(&group).expect("a key")
}

/// A self-signed certificate of the given serial, common name, validity
/// and DNS names, in DER.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-openssl's own tests of the digests it binds, in the layer no crate but atomos-cryptography links (decision 0261, C-CRYPTO-1; CONTRIBUTING.md §13)"
)]
fn certificate(
    key: &PKey<Private>,
    serial: &[u8],
    common: &str,
    (start, end): (i64, i64),
    names: &[String],
) -> Vec<u8> {
    let mut name = X509NameBuilder::new().expect("a name");
    name.append_entry_by_nid(Nid::COMMONNAME, common)
        .expect("a common name");
    let name = name.build().expect("the name");
    let mut builder = X509::builder().expect("a builder");
    builder.set_version(2).expect("version 3");
    let serial =
        Asn1Integer::from_bn(&BigNum::from_slice(serial).expect("a number")).expect("a serial");
    builder.set_serial_number(&serial).expect("the serial");
    builder.set_subject_name(&name).expect("the subject");
    builder.set_issuer_name(&name).expect("the issuer");
    builder.set_pubkey(key).expect("the key");
    builder
        .set_not_before(&Asn1Time::from_unix(start).expect("a time"))
        .expect("the start");
    builder
        .set_not_after(&Asn1Time::from_unix(end).expect("a time"))
        .expect("the end");
    if !names.is_empty() {
        let mut alternative = SubjectAlternativeName::new();
        for name in names {
            alternative.dns(name);
        }
        let alternative = alternative.build().expect("the names");
        builder.append_extension(alternative).expect("added");
    }
    builder.sign(key, MessageDigest::sha256()).expect("signed");
    builder.build().to_der().expect("DER")
}

/// Verifies: REQ-SIGN-222. Technique: partition. Oracle: specification.
///
/// The purposes a certificate's extended key usage names, in its order,
/// read as they were written, code signing's its own constant; none
/// where it has no such extension, and a refusal of its kind where it has
/// two.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-openssl's own tests of the digests it binds, in the layer no crate but atomos-cryptography links (decision 0261, C-CRYPTO-1; CONTRIBUTING.md §13)"
)]
fn the_purposes_of_the_extended_key_usage_are_read_in_their_order() {
    let key = key();
    let without =
        X509::from_der(&certificate(&key, &[1], "none", (0, 86_400), &[])).expect("its own DER");
    assert!(matches!(without.extended_key_usage(), Ok(None)));
    let with = |copies: usize| {
        let mut name = X509NameBuilder::new().expect("a name");
        name.append_entry_by_nid(Nid::COMMONNAME, "purposes")
            .expect("a common name");
        let name = name.build().expect("the name");
        let mut builder = X509::builder().expect("a builder");
        builder.set_version(2).expect("version 3");
        builder.set_subject_name(&name).expect("the subject");
        builder.set_issuer_name(&name).expect("the issuer");
        builder.set_pubkey(&key).expect("the key");
        builder
            .set_not_before(&Asn1Time::from_unix(0).expect("a time"))
            .expect("the start");
        builder
            .set_not_after(&Asn1Time::from_unix(86_400).expect("a time"))
            .expect("the end");
        for _ in 0..copies {
            builder
                .append_extension(
                    ExtendedKeyUsage::new()
                        .client_auth()
                        .server_auth()
                        .code_signing()
                        .build()
                        .expect("the extension"),
                )
                .expect("added");
        }
        builder.sign(&key, MessageDigest::sha256()).expect("signed");
        builder.build()
    };
    let read: Vec<Nid> = with(1)
        .extended_key_usage()
        .expect("read")
        .expect("the extension is there")
        .iter()
        .map(Asn1ObjectRef::nid)
        .collect();
    let named = |purpose: &str| Asn1Object::from_str(purpose).expect("a purpose").nid();
    assert_eq!(
        read,
        [
            named("clientAuth"),
            named("serverAuth"),
            named("codeSigning")
        ]
    );
    assert_eq!(named("codeSigning"), Nid::CODE_SIGN);
    let twice = with(2).extended_key_usage().expect_err("held twice");
    assert!(
        matches!(twice.refusal(), Some(Refusal::Malformed(_))),
        "{}",
        atomos_error::said(&twice)
    );
}

/// A certificate of `key`'s, signed by itself, with `extension` where one
/// is given.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-openssl's own tests of the digests it binds, in the layer no crate but atomos-cryptography links (decision 0261, C-CRYPTO-1; CONTRIBUTING.md §13)"
)]
fn self_signed(key: &PKey<Private>, extension: Option<X509Extension>) -> X509 {
    let mut name = X509NameBuilder::new().expect("a name");
    name.append_entry_by_nid(Nid::COMMONNAME, "constraints")
        .expect("a common name");
    let name = name.build().expect("the name");
    let mut builder = X509::builder().expect("a builder");
    builder.set_version(2).expect("version 3");
    builder.set_subject_name(&name).expect("the subject");
    builder.set_issuer_name(&name).expect("the issuer");
    builder.set_pubkey(key).expect("the key");
    builder
        .set_not_before(&Asn1Time::from_unix(0).expect("a time"))
        .expect("the start");
    builder
        .set_not_after(&Asn1Time::from_unix(86_400).expect("a time"))
        .expect("the end");
    if let Some(extension) = extension {
        builder.append_extension(extension).expect("added");
    }
    builder.sign(key, MessageDigest::sha256()).expect("signed");
    builder.build()
}

/// Verifies: REQ-SIGN-222. Technique: partition. Oracle: specification.
/// A certificate is an authority's where its `basicConstraints` says `cA`,
/// critical or not, and no other: one whose constraints say it is no
/// authority, and one without them, are not.
#[test]
fn a_certificate_is_an_authority_s_where_its_basic_constraints_say_ca() {
    let key = key();
    let constraints = |critical: bool, authority: bool| {
        let mut constraints = BasicConstraints::new();
        if critical {
            constraints.critical();
        }
        if authority {
            constraints.ca();
        }
        Some(constraints.build().expect("the extension"))
    };
    for critical in [false, true] {
        assert!(self_signed(&key, constraints(critical, true)).is_authority());
        assert!(!self_signed(&key, constraints(critical, false)).is_authority());
    }
    assert!(!self_signed(&key, None).is_authority());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CRYPTO-270, REQ-CRYPTO-278. Technique: property. Oracle: invariant.
    #[test]
    fn der_of_any_bytes_is_read_or_refused_without_a_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(read) = X509::from_der(&bytes) {
            let written = read.to_der().expect("a certificate read is written");
            let again = X509::from_der(&written).expect("what was written reads back");
            prop_assert_eq!(again.to_der().expect("written again"), written);
        }
    }

    /// Verifies: REQ-CRYPTO-270, REQ-CRYPTO-278. Technique: property. Oracle: invariant.
    #[test]
    fn pem_of_any_bytes_is_read_or_refused_without_a_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
        framed in any::<bool>(),
    ) {
        let text = if framed {
            [&b"-----BEGIN CERTIFICATE-----\n"[..], &bytes, b"\n-----END CERTIFICATE-----\n"].concat()
        } else {
            bytes
        };
        let single = X509::from_pem(&text);
        let all = X509::stack_from_pem(&text);
        // Every certificate a text holds, the first among them, is read
        // alike by both.
        if let (Ok(single), Ok(all)) = (&single, &all) {
            prop_assert!(all.first().is_some_and(|first| first.to_der().ok() == single.to_der().ok()));
        }
    }

    /// Verifies: REQ-CRYPTO-278. Technique: property. Oracle: relation.
    #[test]
    fn a_certificate_written_as_der_reads_back_to_the_same_der(
        serial in proptest::collection::vec(any::<u8>(), 1..20),
        common in "[a-zA-Z0-9 .-]{1,64}",
        start in SECONDS,
        end in SECONDS,
        names in proptest::collection::vec("[a-z0-9]{1,20}(\\.[a-z0-9]{1,20}){0,3}", 0..4),
    ) {
        let der = certificate(&key(), &serial, &common, (start, end), &names);
        let read = X509::from_der(&der).expect("its own DER");
        prop_assert_eq!(read.to_der().expect("written again"), der.clone());
        let again = X509::from_der(&read.to_der().expect("DER")).expect("read again");
        prop_assert_eq!(again.to_der().expect("DER"), read.to_der().expect("DER"));
        let read_names: Vec<String> = read
            .subject_alt_names()
            .map_or_else(Vec::new, |all| {
                all.iter().filter_map(|name| name.dnsname().ok().flatten().map(ToOwned::to_owned)).collect()
            });
        prop_assert_eq!(read_names, names);
    }

    /// Verifies: REQ-CRYPTO-270, REQ-CRYPTO-278. Technique: property. Oracle: invariant.
    #[test]
    fn a_certificate_s_der_with_a_byte_changed_is_read_or_refused_without_a_panic(
        at in any::<prop::sample::Index>(),
        value in any::<u8>(),
    ) {
        let mut der = certificate(&key(), &[1], "changed", (0, 86_400), &[]);
        let index = at.index(der.len());
        der[index] = value;
        if let Ok(read) = X509::from_der(&der) {
            let written = read.to_der().expect("a certificate read is written");
            let again = X509::from_der(&written).expect("what was written reads back");
            prop_assert_eq!(again.to_der().expect("written again"), written);
        }
    }
}

/// Holds at compile time that `T` is `Send` and `Sync`.
fn shared<T: Send + Sync + ?Sized>() {}

/// Every type of the crate that holds an OpenSSL object, `Send` and
/// `Sync`: a program that names one that is not does not compile.
fn every_object_type_is_shared() {
    use atomos_openssl::asn1::{
        Asn1Integer, Asn1IntegerRef, Asn1Object, Asn1ObjectRef, Asn1OctetString,
        Asn1OctetStringRef, Asn1StringRef, Asn1Time, Asn1TimeRef,
    };
    use atomos_openssl::bn::{BigNumContext, BigNumContextRef, BigNumRef};
    use atomos_openssl::cipher::{Cipher, CipherRef};
    use atomos_openssl::cipher_ctx::CipherCtx;
    use atomos_openssl::derive::Deriver;
    use atomos_openssl::ec::{EcGroupRef, EcPoint, EcPointRef};
    use atomos_openssl::md::MdRef;
    use atomos_openssl::pkey::{Params, Public};
    use atomos_openssl::pkey_ctx::{PkeyCtx, PkeyCtxRef};
    use atomos_openssl::sign::{Signer, Verifier};
    use atomos_openssl::ssl::{
        Ssl, SslAcceptor, SslConnector, SslContext, SslContextRef, SslMethod, SslRef,
    };
    use atomos_openssl::stack::{Stack, StackRef};
    use atomos_openssl::string::{OpensslString, OpensslStringRef};
    use atomos_openssl::x509::request::{X509AttributeRef, X509Req, X509ReqRef};
    use atomos_openssl::x509::store::{
        X509Store, X509StoreBuilder, X509StoreBuilderRef, X509StoreRef,
    };
    use atomos_openssl::x509::verify::{X509VerifyParam, X509VerifyParamRef};
    use atomos_openssl::x509::{
        GeneralName, GeneralNameRef, X509AlgorithmRef, X509Extension, X509ExtensionRef, X509Name,
        X509NameEntryRef, X509NameRef, X509StoreContext, X509StoreContextRef,
    };

    shared::<Asn1Integer>();
    shared::<Asn1IntegerRef>();
    shared::<Asn1Object>();
    shared::<Asn1ObjectRef>();
    shared::<Asn1OctetString>();
    shared::<Asn1OctetStringRef>();
    shared::<Asn1StringRef>();
    shared::<Asn1Time>();
    shared::<Asn1TimeRef>();
    shared::<BigNum>();
    shared::<BigNumRef>();
    shared::<BigNumContext>();
    shared::<BigNumContextRef>();
    shared::<Cipher>();
    shared::<CipherRef>();
    shared::<CipherCtx>();
    shared::<Deriver<'static>>();
    shared::<EcGroup>();
    shared::<EcGroupRef>();
    shared::<EcPoint>();
    shared::<EcPointRef>();
    shared::<MdRef>();
    shared::<MessageDigest>();
    shared::<PKey<Private>>();
    shared::<PKey<Public>>();
    shared::<PKey<Params>>();
    shared::<PKeyRef<Private>>();
    shared::<PKeyRef<Public>>();
    shared::<PkeyCtx<Private>>();
    shared::<PkeyCtxRef<Private>>();
    shared::<Signer<'static>>();
    shared::<Verifier<'static>>();
    shared::<Ssl>();
    shared::<SslRef>();
    shared::<SslAcceptor>();
    shared::<SslConnector>();
    shared::<SslContext>();
    shared::<SslContextRef>();
    shared::<SslMethod>();
    shared::<Stack<X509>>();
    shared::<StackRef<X509>>();
    shared::<OpensslString>();
    shared::<OpensslStringRef>();
    shared::<X509>();
    shared::<X509Ref>();
    shared::<X509Store>();
    shared::<X509StoreRef>();
    shared::<X509StoreBuilder>();
    shared::<X509StoreBuilderRef>();
    shared::<X509StoreContext>();
    shared::<X509StoreContextRef>();
    shared::<X509VerifyParam>();
    shared::<X509VerifyParamRef>();
    shared::<X509Extension>();
    shared::<X509ExtensionRef>();
    shared::<X509Name>();
    shared::<X509NameRef>();
    shared::<X509NameEntryRef>();
    shared::<GeneralName>();
    shared::<GeneralNameRef>();
    shared::<X509AlgorithmRef>();
    shared::<X509Req>();
    shared::<X509ReqRef>();
    shared::<X509AttributeRef>();
    shared::<atomos_openssl::symm::Cipher>();
}

/// Verifies: OS-9. Technique: exhaustive, scenario. Oracle: relation.
///
/// Every type of the crate that holds an OpenSSL object is `Send` and
/// `Sync`, as openssl-threads(7) allows, and one certificate and one key
/// are read from two threads at once, each thread answering what the
/// other does. Inputs: a compile-time property of each type, then a
/// concurrent read.
#[test]
fn every_object_goes_to_and_is_read_from_other_threads() {
    every_object_type_is_shared();
    let key = key();
    let der = certificate(&key, &[7], "shared", (0, 86_400), &["shared".to_owned()]);
    let certificate = X509::from_der(&der).expect("its own DER");
    let read = |certificate: &X509Ref, key: &PKeyRef<Private>| {
        (
            certificate.to_der().expect("DER"),
            certificate.subject_name().to_der().expect("the subject"),
            certificate.public_key().expect("the key").public_eq(key),
            key.public_key_to_der().expect("the public key"),
        )
    };
    let alone = read(&certificate, &key);
    std::thread::scope(|scope| {
        let readers = [
            scope.spawn(|| read(&certificate, &key)),
            scope.spawn(|| read(&certificate, &key)),
        ];
        for reader in readers {
            assert_eq!(reader.join().expect("the thread ran"), alone);
        }
    });
    assert!(alone.2, "the certificate's key is the key");
}

/// Verifies: OS-10, REQ-CRYPTO-270. Technique: exhaustive. Oracle: invariant.
///
/// Every certificate OpenSSL reads from a changed encoding holds each
/// field its ASN.1 template declares required -- the subject, the issuer,
/// both times, the serial and the signature's algorithm -- which the
/// accessors borrow without a check, and which refuse a null pointer
/// under debug assertions, as the tests run. Inputs: exhaustive, every
/// one-bit change of a certificate's DER, and every one-byte cut.
#[test]
fn every_certificate_read_from_changed_der_holds_its_required_fields() {
    let der = certificate(
        &key(),
        &[1],
        "changed",
        (0, 86_400),
        &["changed".to_owned()],
    );
    let mut read = 0_usize;
    for index in 0..der.len() {
        for bit in 0..8 {
            let mut changed = der.clone();
            changed[index] ^= 1 << bit;
            if let Ok(certificate) = X509::from_der(&changed) {
                required(&certificate);
                read += 1;
            }
        }
        assert!(X509::from_der(&der[..index]).is_err(), "cut at {index}");
    }
    assert!(
        read > der.len(),
        "{read} certificates read of the changed DER"
    );
}

/// Reads each required field of `certificate` through its accessor.
fn required(certificate: &X509Ref) {
    drop(certificate.subject_name().to_der());
    drop(certificate.issuer_name().to_der());
    drop(certificate.not_before().to_string());
    drop(certificate.not_after().to_string());
    drop(certificate.serial_number().to_bn());
    drop(format!("{:?}", certificate.signature_algorithm().object()));
}
