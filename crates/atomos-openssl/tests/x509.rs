// SPDX-License-Identifier: Apache-2.0
//
// Written for atomos: property tests of the certificate readers of
// atomos-openssl's x509 module, adopted from rust-openssl 0.10.83 (this
// crate's ATTRIBUTION.md).

//! The certificate readers on any input: DER and PEM read from arbitrary
//! bytes never panic, and a certificate read and written as DER reads back
//! to the same DER; the purposes of its extended key usage read as they
//! were written; and whether it is an authority's, by its basic
//! constraints.

use atomos_openssl::asn1::{Asn1Integer, Asn1Object, Asn1ObjectRef, Asn1Time};
use atomos_openssl::bn::BigNum;
use atomos_openssl::ec::{EcGroup, EcKey};
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, SubjectAlternativeName};
use atomos_openssl::x509::{X509, X509Extension, X509NameBuilder};
use proptest::prelude::*;

/// The first and the last second OpenSSL holds as a time: 0000-01-01 and
/// 9999-12-31T23:59:59Z.
const SECONDS: std::ops::RangeInclusive<i64> = -62_167_219_200..=253_402_300_799;

fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
    PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a key")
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
/// The purposes a certificate's extended key usage names, in its order,
/// read as they were written, code signing's its own constant; none
/// where it has no such extension, and an error where it has two.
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
    assert!(with(2).extended_key_usage().is_err());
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
                all.iter().filter_map(|name| name.dnsname().map(ToOwned::to_owned)).collect()
            });
        prop_assert_eq!(read_names, names);
    }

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
