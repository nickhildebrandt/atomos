// SPDX-License-Identifier: Apache-2.0

//! The EU's real lists verified, and every tampered copy refused.
//!
//! The fixtures, `tests/fixtures/lists/`, as the publishers served them on
//! 2026-12-23 (SHA-256 of each file):
//!
//! - `eu-lotl.xml`, the EU's list of the lists, sequence number 400
//!   (`f515ce22fc3fda5710af4305c413ca92f0246cbd62545cd529df26d96e3cc8c6`),
//!   signed RSA with SHA-512;
//! - `li.xml`, Liechtenstein's, sequence number 50
//!   (`0b1713aef7f71dc3834f4bdd21acc7b2625e1211e4c448306998a0ccd85ed1f0`),
//!   RSA with SHA-512, a service's history written twice at one instant;
//! - `is.xml`, Iceland's, sequence number 41
//!   (`ea3ff288d1e6c6668ea98bfc5b7c1a4e174aae855e093c0afc2648058d97d777`),
//!   RSA with SHA-256;
//! - `el.xml`, Greece's, sequence number 88
//!   (`11c2443e00a54e7861cd60dee2bf1ee56dcbcba4a1e6f155ec61fe39c71d5c6a`),
//!   ECDSA with SHA-512.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use atomos_cryptography::digest::{Sha2, SignatureFormat};
use atomos_cryptography::{base64, public_key};
use atomos_trusted_list::anchors::{Kind, Status};
use atomos_trusted_list::instant::Instant;
use atomos_trusted_list::list::{self, Error, List, Locked, Unverified};
use atomos_trusted_list::signature::{self, DSIG, Signers, XADES};
use atomos_xml::canonical::{Inclusive, Subset, exclusive};
use atomos_xml::document::{Document, ElementNode};
use proptest::strategy::Strategy as _;

use common::{fixture, lotl, pinned};

fn national(bytes: &[u8], lotl: &List) -> Result<List, Error> {
    list::read(bytes).and_then(|read| read.verified(lotl))
}

/// Why the LOTL changed to `text` is refused.
fn refused_lotl(text: &str) -> Error {
    list::read(text.as_bytes())
        .and_then(Unverified::verified_lotl)
        .expect_err("refused")
}

fn said(error: &Error) -> String {
    atomos_error::said(error)
}

/// The three territories' fixtures, by name and digest.
const NATIONAL: [(&str, &str); 3] = [
    (
        "li",
        "0b1713aef7f71dc3834f4bdd21acc7b2625e1211e4c448306998a0ccd85ed1f0",
    ),
    (
        "is",
        "ea3ff288d1e6c6668ea98bfc5b7c1a4e174aae855e093c0afc2648058d97d777",
    ),
    (
        "el",
        "11c2443e00a54e7861cd60dee2bf1ee56dcbcba4a1e6f155ec61fe39c71d5c6a",
    ),
];

/// Verifies: REQ-SIGN-154. Technique: example-based testing on the
/// standard's real artefacts. Oracle: the publishers' own signatures --
/// each digest and signature value the signer computed over its
/// canonical form -- and the lists' own scheme information.
#[test]
fn the_real_lotl_and_three_territories_lists_verify_against_their_signers() {
    let lotl = lotl();
    assert_eq!(lotl.territory.code, "EU");
    assert_eq!(lotl.territory.issue.sequence, 400);
    assert_eq!(
        lotl.territory.issue.issued,
        Instant::parsed("2026-12-22T10:54:35Z").expect("an instant")
    );
    assert_eq!(
        lotl.signature.signing_time.as_deref(),
        Some("2026-12-22T17:09:10Z")
    );
    assert!(
        lotl.signature
            .signer
            .subject()
            .contains("EUROPEAN COMMISSION")
    );
    assert_eq!(
        lotl.pointers.iter().filter(|pointer| pointer.xml).count(),
        32
    );
    assert_eq!(lotl.territory.providers.len(), 0);
    let mut sequences = Vec::new();
    for (name, digest) in NATIONAL {
        let list = national(&pinned(name, digest), &lotl)
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        assert_eq!(list.territory.code, name.to_uppercase());
        sequences.push(list.territory.issue.sequence);
        assert!(!list.territory.providers.is_empty(), "{name}");
    }
    assert_eq!(sequences, [50, 41, 88]);
}

/// Verifies: REQ-SIGN-155, REQ-SIGN-154. Technique: example-based testing
/// of the history read. Oracle: Liechtenstein's list as written -- its
/// Post Qualified CA undersupervision from 2008-06-22T22:00:00Z,
/// accredited from 2009-09-14T22:00:00Z, accreditationrevoked from
/// 2012-12-31T23:00:00Z, undersupervision again a second later,
/// supervisionincessation from 2012-12-31T23:00:02Z written twice and kept
/// once, supervisionceased from 2016-06-30T00:00:00Z, withdrawn from
/// 2016-06-30T22:00:00Z and again from 2026-04-12T22:00:00Z; every period
/// of qualified certificates, and one certificate. Which of two periods
/// from one instant holds is `list.rs`'s unit test.
#[test]
fn a_service_s_history_is_read_in_order_and_a_period_written_twice_once() {
    let lotl = lotl();
    let list = national(&fixture("li"), &lotl).expect("verified");
    let service = list
        .territory
        .providers
        .iter()
        .flat_map(|provider| &provider.services)
        .find(|service| service.name == "Liechtenstein Post Qualified CA")
        .expect("the service");
    let periods: Vec<(String, Status)> = service
        .periods
        .iter()
        .map(|period| (period.since.to_string(), period.status))
        .collect();
    assert_eq!(
        periods,
        [
            ("2008-06-22T22:00:00Z".to_owned(), Status::UnderSupervision),
            ("2009-09-14T22:00:00Z".to_owned(), Status::Accredited),
            (
                "2012-12-31T23:00:00Z".to_owned(),
                Status::AccreditationRevoked
            ),
            ("2012-12-31T23:00:01Z".to_owned(), Status::UnderSupervision),
            (
                "2012-12-31T23:00:02Z".to_owned(),
                Status::SupervisionInCessation
            ),
            ("2016-06-30T00:00:00Z".to_owned(), Status::SupervisionCeased),
            ("2016-06-30T22:00:00Z".to_owned(), Status::Withdrawn),
            ("2026-04-12T22:00:00Z".to_owned(), Status::Withdrawn),
        ]
    );
    assert!(
        service
            .periods
            .iter()
            .all(|period| period.kind == Some(Kind::QualifiedCertificates))
    );
    assert_eq!(service.identities.len(), 1);
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of the
/// signers a territory's list is accepted from. Oracle: the LOTL's
/// pointers -- a list is believed only from a signer the LOTL names for
/// its own territory, and from none where the LOTL names none.
#[test]
fn a_territory_s_list_is_believed_only_from_the_signers_the_lotl_names_for_it() {
    let lotl = lotl();
    let liechtenstein = fixture("li");
    let mut elsewhere = lotl.clone();
    for pointer in &mut elsewhere.pointers {
        if pointer.territory == "LI" {
            pointer.territory = "XX".to_owned();
        }
    }
    let error = national(&liechtenstein, &elsewhere).expect_err("unpointed");
    assert!(
        matches!(&error, Error::Unpointed(code) if code == "LI"),
        "{}",
        said(&error)
    );
    let mut swapped = lotl.clone();
    let iceland = swapped
        .pointers
        .iter()
        .find(|pointer| pointer.territory == "IS" && pointer.xml)
        .expect("Iceland's pointer")
        .signers
        .clone();
    for pointer in &mut swapped.pointers {
        if pointer.territory == "LI" {
            pointer.signers.clone_from(&iceland);
        }
    }
    let error = national(&liechtenstein, &swapped).expect_err("untrusted");
    assert!(
        matches!(&error, Error::Signature(signature::Error::Untrusted { subject, .. }) if subject.contains("Trusted List 8")),
        "{}",
        said(&error)
    );
    // The LOTL is no territory's list, and a territory's list no LOTL.
    let error = national(
        &pinned(
            "eu-lotl",
            "f515ce22fc3fda5710af4305c413ca92f0246cbd62545cd529df26d96e3cc8c6",
        ),
        &lotl,
    )
    .expect_err("no territory's list");
    assert!(matches!(&error, Error::Type { .. }), "{}", said(&error));
    let error = list::read(&liechtenstein)
        .and_then(Unverified::verified_lotl)
        .expect_err("no LOTL");
    assert!(matches!(&error, Error::Type { .. }), "{}", said(&error));
}

/// One tampered copy: the fixture `name` with `from` replaced by `to` the
/// first time it stands, and what it is refused for.
fn tampered(name: &str, from: &str, to: &str) -> Error {
    let text = String::from_utf8(fixture(name)).expect("UTF-8");
    assert!(text.contains(from), "{name} holds {from}");
    let changed = text.replacen(from, to, 1);
    let lotl = lotl();
    let read = list::read(changed.as_bytes());
    let verified = if name == "eu-lotl" {
        read.and_then(Unverified::verified_lotl)
    } else {
        read.and_then(|read| read.verified(&lotl))
    };
    verified.expect_err("refused")
}

/// Verifies: REQ-SIGN-154, REQ-SIGN-155. Technique: fault injection of
/// the namespace's spelling: the history's elements declared again in the
/// list's own namespace, its URI spelled by a character reference -- the
/// same canonical form, so the signature still verifies. Oracle: the
/// untouched list -- every period the reader is given is there, none
/// hidden in what the reader would otherwise take for another namespace.
#[test]
fn a_namespace_respelled_by_a_reference_hides_no_part_of_a_list() {
    let lotl = lotl();
    let original = national(&fixture("li"), &lotl).expect("verified");
    let text = String::from_utf8(fixture("li")).expect("UTF-8");
    for respelled in [
        "<ServiceHistoryInstance xmlns=\"http://uri.etsi.org/02231/v2&#35;\">",
        "<ServiceHistoryInstance xmlns=\"&#104;ttp://uri.etsi.org/02231/v2#\">",
    ] {
        let changed = text.replace("<ServiceHistoryInstance>", respelled);
        assert!(changed.contains(respelled), "{respelled}");
        let list = national(changed.as_bytes(), &lotl)
            .unwrap_or_else(|error| panic!("{respelled}: {}", said(&error)));
        assert_eq!(list.territory, original.territory, "{respelled}");
    }
}

/// Verifies: REQ-SIGN-154. Technique: fault injection, one tampered copy
/// per class of element a forger would change -- a service added, a
/// status changed, a certificate changed, the signed properties changed, a
/// byte of the signature value. Oracle: the requirement -- the build
/// refuses every list whose signature does not verify, saying which part
/// was changed.
#[test]
fn every_tampered_copy_of_a_real_list_is_refused() {
    let service = "<TSPService>";
    let error = tampered(
        "is",
        "<TSPServices>",
        &format!(
            "<TSPServices>{service}<ServiceInformation><ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier><ServiceName><Name xml:lang=\"en\">Forged</Name></ServiceName><ServiceDigitalIdentity/><ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus><StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime></ServiceInformation></TSPService>"
        ),
    );
    assert!(
        matches!(
            &error,
            Error::Signature(signature::Error::Digest("the list"))
        ),
        "{}",
        said(&error)
    );
    let error = tampered(
        "el",
        "Svcstatus/withdrawn</ServiceStatus>",
        "Svcstatus/granted</ServiceStatus>",
    );
    assert!(
        matches!(
            &error,
            Error::Signature(signature::Error::Digest("the list"))
        ),
        "{}",
        said(&error)
    );
    let error = tampered("li", "<X509Certificate>MII", "<X509Certificate>\nMII");
    assert!(
        matches!(
            &error,
            Error::Signature(signature::Error::Digest("the list"))
        ),
        "{}",
        said(&error)
    );
    let error = tampered(
        "eu-lotl",
        "<xades:SigningTime>2026-12-22T17",
        "<xades:SigningTime>2026-12-23T17",
    );
    assert!(
        matches!(
            &error,
            Error::Signature(signature::Error::Digest("the signed properties"))
        ),
        "{}",
        said(&error)
    );
    let text = String::from_utf8(fixture("is")).expect("UTF-8");
    let at = text.find("SignatureValue").expect("a value");
    let start = at + text[at..].find('>').expect("its tag's end") + 1;
    let mut bytes = text.into_bytes();
    bytes[start + 10] = if bytes[start + 10] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let error = national(&bytes, &lotl()).expect_err("refused");
    assert!(
        matches!(&error, Error::Signature(signature::Error::Value)),
        "{}",
        said(&error)
    );
}

/// The departures from the profile, each a change of the LOTL and the
/// words its refusal says.
fn departures() -> Vec<(&'static str, &'static str, &'static str)> {
    let lotl_reference = "URI=\"#xades-id-716a91de6821792c0bd68f6e733c9520\"";
    vec![
        (
            "<SchemeInformation>",
            "<SchemeInformation Id=\"xades-id-716a91de6821792c0bd68f6e733c9520\">",
            "names 2 elements",
        ),
        (lotl_reference, "URI=\"#nowhere\"", "names 0 elements"),
        (
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
            "",
            "other than the profile's transforms",
        ),
        (
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512\"/>",
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\"/>",
            "rsa-sha1",
        ),
        (
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>",
            "REC-xml-c14n",
        ),
        (
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>/XY8",
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/><ds:DigestValue>/XY8",
            "xmldsig#sha1",
        ),
        (
            "Type=\"http://uri.etsi.org/01903#SignedProperties\"",
            "",
            "not the list itself",
        ),
        (
            "<ds:KeyInfo>",
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>!</ds:X509Certificate></ds:X509Data>",
            "certificate is no base64",
        ),
        (
            "<ds:SignatureValue Id=\"value-id-716a91de6821792c0bd68f6e733c9520\">",
            "<ds:SignatureValue Id=\"value-id-716a91de6821792c0bd68f6e733c9520\">!",
            "value is no base64",
        ),
        (
            "<xades:CertDigest><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>",
            "<xades:CertDigest><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>!",
            "certificate digest is no base64",
        ),
        (
            "<xades:QualifyingProperties xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\"",
            "<xades:QualifyingProperties xmlns:xades=\"http://uri.etsi.org/01903/v1.4.1#\"",
            "no QualifyingProperties",
        ),
        (
            "</xades:QualifyingProperties>",
            "</xades:QualifyingProperties><xades:QualifyingProperties xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\"/>",
            "has 2 QualifyingProperties",
        ),
        (
            "Target=\"#id-716a91de6821792c0bd68f6e733c9520\"",
            "Target=\"#elsewhere\"",
            "name `#elsewhere`",
        ),
        (
            " Id=\"id-716a91de6821792c0bd68f6e733c9520\"",
            "",
            "has no Id",
        ),
        (
            "<ds:Reference Id=\"ref-enveloped-signature\" URI=\"\">",
            "<ds:Reference Id=\"ref-enveloped-signature\">",
            "has no URI",
        ),
        (
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512\"/>",
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512\"/>",
            "has 2 SignatureMethod",
        ),
        (
            "<xades:CertDigest>",
            "<xades:CertDigest><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
            "has 2 DigestMethod",
        ),
        (
            "</ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>/XY8",
            "</ds:Transforms><ds:Transforms/><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>/XY8",
            "has 2 Transforms",
        ),
        (
            "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
            "<ds:Transforms><ds:Object/><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
            "other than the profile's transforms",
        ),
        (
            "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>/XY8",
            "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"ns2\"/><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"ns3\"/></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>/XY8",
            "has 2 InclusiveNamespaces",
        ),
    ]
}

/// Verifies: REQ-SIGN-154. Technique: fault injection on the signature's
/// structure, one copy per rule of the profile (TS 119 612, clause 5.7.1;
/// signature wrapping). Oracle: the profile -- each departure refused
/// before any digest is believed, by name.
#[test]
fn every_departure_from_the_signature_s_profile_is_refused_by_name() {
    for (from, to, wanted) in departures() {
        let error = tampered("eu-lotl", from, to);
        let said = said(&error);
        assert!(said.contains(wanted), "{from} -> {said}");
    }
}

/// Verifies: REQ-SIGN-154, REQ-SIGN-156. Technique: fault injection of a
/// certificate OpenSSL reads and DER does not write -- a byte after it,
/// which `Certificate::read_der` took before it held a certificate to DER
/// -- in each place a certificate someone else issued is read: a
/// service's identity in Iceland's list, the signature's key information,
/// and an authority of the organisation's. Oracle: refusal by name, with
/// the binding's words for it (`TRAILING`) -- the list, its signature or
/// the anchors are refused, and no certificate is passed over as though it
/// were not there.
#[test]
fn a_certificate_with_a_byte_after_it_is_refused_by_name_where_it_is_read() {
    /// What atomos-openssl says of bytes after a certificate's one DER
    /// encoding, which it refuses before anything reads the certificate
    /// (`Refusal::TrailingBytes`, X.690 10).
    const TRAILING: &str = "bytes after the one DER encoding";
    let text = String::from_utf8(fixture("is")).expect("UTF-8");
    let lotl = lotl();
    let iceland = national(&fixture("is"), &lotl).expect("verified");
    // Each certificate the list writes as `<name>`, as it stands.
    let written = |name: &str| -> Vec<String> {
        text.split(&format!("<{name}>"))
            .skip(1)
            .filter_map(|after| after.split_once('<'))
            .map(|(certificate, _)| certificate.to_owned())
            .collect()
    };
    let der = |certificate: &str| -> Vec<u8> {
        let packed: String = certificate.split_whitespace().collect();
        base64::decode(&packed).expect("base64")
    };
    let appended = |certificate: &str| -> Vec<u8> {
        let mut der = der(certificate);
        der.push(0);
        der
    };
    // A service the anchors keep, its certificate written with a byte
    // after it wherever the list writes it.
    let kept = iceland
        .territory
        .providers
        .first()
        .and_then(|provider| provider.services.first())
        .and_then(|service| service.identities.first())
        .expect("a service kept")
        .der()
        .to_vec();
    let service = written("X509Certificate")
        .into_iter()
        .find(|certificate| der(certificate) == kept)
        .expect("the service's certificate, as the list writes it");
    let changed = text.replace(&service, &base64::encode(&appended(&service)));
    let error = list::read(changed.as_bytes())
        .map(|_| ())
        .expect_err("refused");
    assert!(matches!(&error, Error::Identity(_)), "{}", said(&error));
    assert!(said(&error).contains(TRAILING), "{}", said(&error));
    let [signer] = written("ds:X509Certificate")
        .try_into()
        .expect("one signer");
    let error = tampered("is", &signer, &base64::encode(&appended(&signer)));
    assert!(
        matches!(&error, Error::Signature(signature::Error::Unread(_))),
        "{}",
        said(&error)
    );
    assert!(said(&error).contains(TRAILING), "{}", said(&error));
    let error = list::anchors(&lotl, vec![iceland], vec![appended(&service)]).expect_err("refused");
    assert!(matches!(&error, Error::Organisation(_)), "{}", said(&error));
    assert!(said(&error).contains(TRAILING), "{}", said(&error));
}

/// Verifies: REQ-SIGN-154. Technique: fault injection on the signature's
/// parts, each moved, doubled or taken away (signature wrapping). Oracle:
/// the profile -- one value, one signature, one reference of each kind, an
/// Id naming the signature's own signed properties, one certificate named
/// and carried -- each departure refused by name.
#[test]
fn the_signature_s_parts_moved_doubled_or_taken_away_are_refused() {
    let text = String::from_utf8(fixture("eu-lotl")).expect("UTF-8");
    let unvalued = text
        .replacen("<ds:SignatureValue ", "<ds:Value ", 1)
        .replacen("</ds:SignatureValue>", "</ds:Value>", 1);
    let error = refused_lotl(&unvalued);
    assert!(
        said(&error).contains("no SignatureValue"),
        "{}",
        said(&error)
    );
    let signature = &text[text.rfind("<ds:Signature ").expect("a signature")
        ..text.rfind("</TrustServiceStatusList>").expect("the end")];
    let doubled = text.replacen(
        "</SchemeInformation>",
        &format!("</SchemeInformation>{signature}"),
        1,
    );
    let error = refused_lotl(&doubled);
    assert!(
        matches!(&error, Error::Signature(signature::Error::Signatures(2))),
        "{}",
        said(&error)
    );
    // The signed properties' Id moved to another element: it names one,
    // and not the signed properties.
    let moved = text
        .replacen(
            "<xades:SignedProperties Id=\"xades-id-716a91de6821792c0bd68f6e733c9520\">",
            "<xades:SignedProperties Id=\"elsewhere\">",
            1,
        )
        .replacen(
            "<SchemeInformation>",
            "<SchemeInformation Id=\"xades-id-716a91de6821792c0bd68f6e733c9520\">",
            1,
        );
    let error = refused_lotl(&moved);
    assert!(
        matches!(&error, Error::Signature(signature::Error::References)),
        "{}",
        said(&error)
    );
    // A reference to the list given twice, and the signed properties'
    // reference taken away.
    let info_end = text.find("</ds:SignedInfo>").expect("its end");
    let first = text
        .find("<ds:Reference Id=\"ref-enveloped-signature\"")
        .expect("the list's reference");
    let second = text
        .find("<ds:Reference Type=")
        .expect("the properties' reference");
    let mut twice = text.clone();
    twice.replace_range(second..info_end, &text[first..second]);
    let error = refused_lotl(&twice);
    assert!(
        matches!(&error, Error::Signature(signature::Error::References)),
        "{}",
        said(&error)
    );
    let mut alone = text.clone();
    alone.replace_range(second..info_end, "");
    let error = refused_lotl(&alone);
    assert!(
        matches!(&error, Error::Signature(signature::Error::References)),
        "{}",
        said(&error)
    );
    // The certificate the signed properties name, not carried.
    let carried = text.find("<ds:X509Certificate>").expect("a certificate");
    let end = text[carried..]
        .find("</ds:X509Certificate>")
        .expect("its end")
        + carried;
    let mut other = text.clone();
    other.replace_range(carried + 20..end, &list_signer_of_iceland());
    let error = refused_lotl(&other);
    assert!(
        matches!(&error, Error::Signature(signature::Error::Signer(0))),
        "{}",
        said(&error)
    );
    // The certificate named, carried twice.
    let twice = text.replacen(
        "<ds:X509Data>",
        &format!("<ds:X509Data>{}", &text[carried..end + 21]),
        1,
    );
    let error = refused_lotl(&twice);
    assert!(
        matches!(&error, Error::Signature(signature::Error::Signer(2))),
        "{}",
        said(&error)
    );
}

/// Verifies: REQ-SIGN-154. Technique: equivalence partitioning of the
/// algorithms a signature and a digest may name. Oracle: RFC 9231's URIs
/// -- the LOTL's signature, RSA PKCS #1 v1.5 over SHA-512, named by any
/// other RSA URI is no signature of its signer's, an ECDSA URI needs
/// another kind of key, and a reference digested by SHA-384 holds no
/// SHA-384 of what it names. That each URI names its own scheme is
/// `every_scheme_and_digest_a_list_may_be_signed_in_verifies_end_to_end`'s.
#[test]
fn each_algorithm_a_signature_may_name_is_the_one_its_uri_says() {
    let method =
        "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512\"/>";
    for (uri, wanted) in [
        (
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "not the signer's",
        ),
        (
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            "not the signer's",
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
            "not the signer's",
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
            "not the signer's",
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
            "not the signer's",
        ),
        (
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            "no elliptic-curve key",
        ),
        (
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
            "no elliptic-curve key",
        ),
        (
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
            "no elliptic-curve key",
        ),
    ] {
        let error = tampered(
            "eu-lotl",
            method,
            &format!("<ds:SignatureMethod Algorithm=\"{uri}\"/>"),
        );
        let said = said(&error);
        assert!(said.contains(wanted), "{uri}: {said}");
    }
    let error = tampered(
        "eu-lotl",
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><ds:DigestValue>/XY8",
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#sha384\"/><ds:DigestValue>/XY8",
    );
    assert!(
        matches!(
            &error,
            Error::Signature(signature::Error::Digest("the list"))
        ),
        "{}",
        said(&error)
    );
}

/// Verifies: REQ-SIGN-154, REQ-SIGN-157. Technique: fault injection of an
/// `InclusiveNamespaces` `PrefixList` into a real signature. Oracle: the
/// Recommendation -- a prefix listed is rendered at the apex whether used or
/// not, so the list's canonical form, and then `ds:SignedInfo`'s, are no
/// longer the ones signed.
#[test]
fn a_prefix_list_added_changes_what_is_digested_and_signed() {
    let exclusive = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>";
    let listed = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"ns2 ns3\"/></ds:Transform>";
    let error = tampered("eu-lotl", exclusive, listed);
    assert!(
        matches!(
            &error,
            Error::Signature(signature::Error::Digest("the list"))
        ),
        "{}",
        said(&error)
    );
    let error = tampered(
        "eu-lotl",
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"xades\"/></ds:CanonicalizationMethod>",
    );
    assert!(
        matches!(&error, Error::Signature(signature::Error::Value)),
        "{}",
        said(&error)
    );
}

/// Verifies: REQ-SIGN-154, REQ-SIGN-157. Technique: boundary value
/// analysis of an `InclusiveNamespaces` `PrefixList` injected into a real
/// signature: as many distinct prefixes as the list's bounds hold declared
/// in scope, and one more. Oracle: the bounds -- the list the unverified
/// document carries is refused by name before any element is rendered
/// against it; one within them is read, and since none of its prefixes is
/// declared in the list, the list's canonical form and digest stay as
/// signed and only `ds:SignedInfo`, which now holds it, fails the signature.
#[test]
fn a_prefix_list_longer_than_the_bounds_hold_in_scope_is_refused_by_name() {
    let exclusive = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>";
    let listed = |count: usize| {
        let prefixes: Vec<String> = (0..count).map(|n| format!("p{n}")).collect();
        format!(
            "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"{}\"/></ds:Transform>",
            prefixes.join(" ")
        )
    };
    let most = atomos_trusted_list::list::BOUNDS.declarations;
    let error = tampered("eu-lotl", exclusive, &listed(most + 1));
    assert!(
        matches!(
            &error,
            Error::Signature(signature::Error::Prefixes(overlong))
                if overlong.most == most
        ),
        "{}",
        said(&error)
    );
    let error = tampered("eu-lotl", exclusive, &listed(most));
    assert!(
        matches!(&error, Error::Signature(signature::Error::Value)),
        "{}",
        said(&error)
    );
}

/// Iceland's signer's certificate, as its list carries it.
fn list_signer_of_iceland() -> String {
    let text = String::from_utf8(fixture("is")).expect("UTF-8");
    let at = text.rfind("X509Certificate>").expect("a certificate");
    let start = text[..at].rfind("X509Certificate>").expect("its start") + "X509Certificate>".len();
    text[start..at]
        .trim_end_matches("</ds:")
        .trim_end_matches("</")
        .to_owned()
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of what is no
/// trusted list. Oracle: TS 119 612's structure -- a document of another
/// root, or a list missing what its scheme must say, is refused by name.
#[test]
fn what_is_no_trusted_list_is_refused_by_what_it_lacks() {
    let root = "<TrustServiceStatusList xmlns=\"http://uri.etsi.org/02231/v2#\">";
    let scheme = "<SchemeInformation><TSLType>t</TSLType><SchemeTerritory>XX</SchemeTerritory><TSLSequenceNumber>1</TSLSequenceNumber><ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>";
    for (document, wanted) in [
        ("<a/>".to_owned(), "no trusted list"),
        (
            format!("{root}</TrustServiceStatusList>"),
            "scheme information",
        ),
        (
            format!("{root}<SchemeInformation/></TrustServiceStatusList>"),
            "type",
        ),
        (
            format!("{root}{scheme}</SchemeInformation></TrustServiceStatusList>"),
            "next update",
        ),
        (
            format!(
                "{root}{}</SchemeInformation></TrustServiceStatusList>",
                scheme.replace("2026-01-01T00:00:00Z", "yesterday")
            ),
            "issue is no instant",
        ),
        (
            format!(
                "{root}{scheme}<NextUpdate/><PointersToOtherTSL><OtherTSLPointer/></PointersToOtherTSL></SchemeInformation></TrustServiceStatusList>"
            ),
            "pointer's territory",
        ),
        (
            format!(
                "{root}{scheme}<NextUpdate/></SchemeInformation><TrustServiceProviderList><TrustServiceProvider/></TrustServiceProviderList></TrustServiceStatusList>"
            ),
            "provider's information",
        ),
        (
            "<a".to_owned(),
            "in the list: line 1, column 1: a start tag is not closed before the document ends",
        ),
        (
            format!(
                "{root}{scheme}<NextUpdate/></SchemeInformation><TrustServiceProviderList><TrustServiceProvider><TSPInformation/><TSPServices><TSPService><ServiceInformation><ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier><ServiceName><Name xml:lang=\"en\">  </Name></ServiceName><ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus><StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime></ServiceInformation></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList></TrustServiceStatusList>"
            ),
            "name is missing",
        ),
        (
            format!(
                "{root}{scheme}<NextUpdate/></SchemeInformation><TrustServiceProviderList><TrustServiceProvider><TSPInformation/><TSPServices><TSPService><ServiceInformation><ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier><ServiceName><Name>A</Name></ServiceName><ServiceDigitalIdentity><DigitalId><X509Certificate>!</X509Certificate></DigitalId></ServiceDigitalIdentity><ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus><StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime></ServiceInformation></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList></TrustServiceStatusList>"
            ),
            "certificate is missing",
        ),
    ] {
        let error = list::read(document.as_bytes()).expect_err("refused");
        let said = said(&error);
        assert!(said.contains(wanted), "{document}: {said}");
    }
    // A closed list says no next update, and holds no signature; a
    // provider of no services is left out.
    let closed = format!(
        "{root}{scheme}<NextUpdate/></SchemeInformation><TrustServiceProviderList><TrustServiceProvider><TSPInformation/></TrustServiceProvider></TrustServiceProviderList></TrustServiceStatusList>"
    );
    let read = list::read(closed.as_bytes()).expect("read");
    let error = read.verified(&lotl()).expect_err("unpointed");
    assert!(
        matches!(&error, Error::Unpointed(code) if code == "XX"),
        "{}",
        said(&error)
    );
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of the
/// signers pinned. Oracle: `data/lotl-signers` -- six certificates, each by
/// a SHA-256 of 64 hexadecimal digits, the LOTL's own signer among them.
#[test]
fn the_lotl_s_signers_are_pinned_as_the_file_says() {
    let Signers(pinned) = list::lotl_signers();
    assert_eq!(pinned.len(), 6);
    let file = include_str!("../data/lotl-signers");
    for (line, digest) in file
        .lines()
        .filter(|line| !line.starts_with('#'))
        .zip(&pinned)
    {
        let hex = atomos_hexadecimal::encode(digest);
        assert!(line.starts_with(&hex), "{line}");
    }
    let signer = lotl().signature.signer;
    assert!(pinned.contains(&signer.fingerprint().expect("a fingerprint")));
}

/// Verifies: REQ-SIGN-154. Technique: differential testing against the
/// publication the pins are owed to. Oracle: OJ C/2026/1944 of 15 April
/// 2026, its annex's six LOTL-signing certificates in PEM, as the
/// Publications Office served it on 2026-12-23
/// (`tests/fixtures/official-journal/c-2026-1944.xhtml`, SHA-256
/// `8454f850d2d3622e24d17a01e08ea32bbfe671eb514f6eb86dfd685a0ac8cae8`) --
/// the pins are the SHA-256 of exactly those certificates, and the
/// publication names the LOTL's location.
#[test]
fn the_lotl_s_signers_are_the_ones_the_official_journal_publishes() {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/official-journal/c-2026-1944.xhtml"
    ))
    .expect("the fixture");
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
        "8454f850d2d3622e24d17a01e08ea32bbfe671eb514f6eb86dfd685a0ac8cae8"
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    let mut published = Vec::new();
    for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let (block, _) = block
            .split_once("-----END CERTIFICATE-----")
            .expect("an end");
        // The annex sets each line of base64 in a paragraph of its own.
        let mut base64 = String::new();
        let mut in_tag = false;
        for character in block.chars() {
            match character {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ if in_tag || character.is_whitespace() => {}
                _ => base64.push(character),
            }
        }
        let der = atomos_cryptography::base64::decode(&base64).expect("base64");
        published.push(atomos_cryptography::digest::content(&der));
    }
    let Signers(mut pins) = list::lotl_signers();
    published.sort_unstable();
    pins.sort_unstable();
    assert_eq!(published.len(), 6);
    assert_eq!(published, pins);
    assert!(text.contains("https://ec.europa.eu/tools/lotl/eu-lotl.xml"));
}

/// Verifies: REQ-SIGN-159. Technique: boundary-value analysis of the
/// build's instant against the list's next update -- the second of it and
/// the one after -- and of the sequence number taken before under the
/// list's own signer -- the same and one more; a list closed for good.
/// Oracle: the coordinator's ruling of 2026-12-23 -- a list whose next
/// update lies before the build, or older than the one taken, is refused,
/// whatever its signature.
#[test]
fn a_list_is_current_until_its_next_update_and_never_older_than_the_one_taken() {
    let lotl = lotl();
    let at = |text: &str| Instant::parsed(text).expect("an instant");
    let next = at("2027-06-21T09:54:35Z");
    let own = lotl.locked().expect("its lock");
    assert_eq!(own.sequence(), 400);
    assert!(lotl.current(at("2026-12-23T00:00:00Z"), &[]).is_ok());
    assert!(lotl.current(next, std::slice::from_ref(&own)).is_ok());
    let stale = lotl
        .current(at("2027-06-21T09:54:36Z"), &[])
        .expect_err("stale");
    assert!(
        matches!(stale, Error::Stale(when) if when == next),
        "{}",
        said(&stale)
    );
    assert!(said(&stale).contains("2027-06-21T09:54:35Z"));
    let older = lotl
        .current(
            at("2026-12-23T00:00:00Z"),
            &[Locked::new(own.territory(), own.signer(), 401)],
        )
        .expect_err("older");
    assert!(
        matches!(
            older,
            Error::Older {
                found: 400,
                locked: 401
            }
        ),
        "{}",
        said(&older)
    );
    assert!(
        said(&older).contains(
            "the list's sequence number is 400, lower than the 401 taken before under a signer \
             still named for it"
        ),
        "{}",
        said(&older)
    );
    let mut closed = lotl;
    closed.territory.issue.next_update = None;
    let error = closed
        .current(at("2026-12-23T00:00:00Z"), &[])
        .expect_err("closed");
    assert!(matches!(error, Error::Closed), "{}", said(&error));
}

/// Verifies: REQ-SIGN-159. Technique: partition of the signers a lock was
/// taken under -- the list's own, another the authority names beside it,
/// one it names no more -- each at the list's number plus one and at the
/// most a number holds, and of the territory it was taken of. Oracle:
/// CONTRIBUTING §12 (C-KEPT-1) and decision 0321 as amended 2026-12-30:
/// TS 119 612 goes on counting across the signers named at once (clause
/// 5.3.2), a lock taken under a signer no longer named stops counting, and
/// a lock is of its territory's lists alone.
#[test]
fn a_list_is_held_to_the_locks_of_the_signers_its_authority_names_now() {
    let lotl = lotl();
    let at = Instant::parsed("2026-12-23T00:00:00Z").expect("an instant");
    let taken = lotl.locked().expect("its lock");
    let (code, own) = (taken.territory(), taken.signer());
    assert_eq!(code, "EU");
    let Signers(pinned) = list::lotl_signers();
    let beside = *pinned
        .iter()
        .find(|signer| **signer != own)
        .expect("six signers pinned");
    let gone = [0x5a; 32];
    assert!(!pinned.contains(&gone));
    for sequence in [401, u64::MAX] {
        for named in [own, beside] {
            let older = lotl
                .current(at, &[Locked::new(code, named, sequence)])
                .expect_err("older");
            assert!(
                matches!(older, Error::Older { found: 400, locked } if locked == sequence),
                "{}",
                said(&older)
            );
        }
        assert!(
            lotl.current(at, &[Locked::new(code, gone, sequence)])
                .is_ok(),
            "a lock under a signer the authority names no more stops counting"
        );
        assert!(
            lotl.current(at, &[Locked::new("EL", own, sequence)])
                .is_ok(),
            "a lock of another territory's lists counts for none of these"
        );
    }
    // The highest lock among the signers named counts, whatever lies beside
    // it.
    let locks = [
        Locked::new(code, gone, u64::MAX),
        Locked::new(code, own, 399),
        Locked::new(code, beside, 400),
    ];
    assert!(lotl.current(at, &locks).is_ok());
    let locks = [Locked::new(code, own, 399), Locked::new(code, beside, 402)];
    assert!(matches!(
        lotl.current(at, &locks),
        Err(Error::Older {
            found: 400,
            locked: 402
        })
    ));
}

/// The three territories' lists, each verified against a LOTL that names
/// for every territory the signers `named` holds -- a set of the three
/// lists' own signers by bit, in [`NATIONAL`]'s order -- by the list's
/// index and that set, for each set that holds the list's own: the three
/// signers stand for three of one territory, each list said to be
/// Greece's once verified. Their providers are left out and their next
/// update moved past every instant, as their number alone is judged here.
static NAMED: LazyLock<BTreeMap<(usize, u8), List>> = LazyLock::new(|| {
    let lotl = lotl();
    let fixtures: Vec<Vec<u8>> = NATIONAL
        .iter()
        .map(|(name, digest)| pinned(name, digest))
        .collect();
    let verified: Vec<List> = fixtures
        .iter()
        .map(|bytes| national(bytes, &lotl).expect("verified"))
        .collect();
    let mut named = BTreeMap::new();
    for set in 1u8..8 {
        let signers: Vec<Vec<u8>> = verified
            .iter()
            .enumerate()
            .filter(|(index, _)| set & 1 << index != 0)
            .map(|(_, list)| list.signature.signer.der().expect("its DER"))
            .collect();
        let mut naming = lotl.clone();
        for pointer in &mut naming.pointers {
            if verified
                .iter()
                .any(|list| list.territory.code == pointer.territory)
            {
                pointer.signers.clone_from(&signers);
            }
        }
        for (index, bytes) in fixtures.iter().enumerate() {
            if set & 1 << index != 0 {
                let mut list = national(bytes, &naming).expect("verified");
                "EL".clone_into(&mut list.territory.code);
                list.territory.providers.clear();
                list.territory.issue.next_update = Some(Instant(i64::MAX));
                named.insert((index, set), list);
            }
        }
    }
    named
});

/// What a territory's signers do, as the build meets their lists.
#[derive(Debug, Clone, Copy)]
enum Act {
    /// The LOTL names the signers of this set, by bit.
    Name(u8),
    /// The signer picked of those named signs the territory's next list.
    Genuine(usize),
    /// Whoever holds a copy of the key of the signer picked signs a list
    /// numbered the most a number holds.
    Hostile(usize),
}

/// The signer `pick` picks of the set `named`.
fn picked(named: u8, pick: usize) -> usize {
    let members: Vec<usize> = (0..NATIONAL.len())
        .filter(|index| named & 1 << index != 0)
        .collect();
    members[pick % members.len()]
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIGN-159. Technique: property, state-based
    /// (CONTRIBUTING §7a rule 11, C-KEPT-1): a series in which the LOTL
    /// names one signer, two or three at once and rotates them, the
    /// signers named sign the territory's lists in its order, and lists
    /// numbered `u64::MAX` are signed with copies of their keys among
    /// them, each list taken locked under its signer. Oracle: decision 0321
    /// as amended 2026-12-30: every genuine list is taken unless a signer
    /// the LOTL names now signed one numbered past it, whichever named
    /// signer signs -- TS 119 612 counts on across them -- and once the LOTL
    /// names none that did, every genuine list is taken again.
    #[test]
    fn every_genuine_list_is_taken_once_the_lotl_names_no_signer_that_signed_one_at_the_most(
        first in 1u8..8,
        acts in proptest::collection::vec(
            proptest::prop_oneof![
                (1u8..8).prop_map(Act::Name),
                (0usize..3).prop_map(Act::Genuine),
                (0usize..3).prop_map(Act::Hostile),
            ],
            1..16,
        ),
    ) {
        let (mut named, mut hostile, mut sequence) = (first, 0u8, 88u64);
        let mut locks: Vec<Locked> = Vec::new();
        for act in acts {
            let (signer, number) = match act {
                Act::Name(set) => {
                    named = set;
                    continue;
                }
                Act::Genuine(pick) => {
                    sequence += 1;
                    (picked(named, pick), sequence)
                }
                Act::Hostile(pick) => (picked(named, pick), u64::MAX),
            };
            let mut list = NAMED[&(signer, named)].clone();
            list.territory.issue.sequence = number;
            let epoch = Instant(list.signature.signer.not_before().expect("its notBefore"));
            let judged = list.current(epoch, &locks);
            match (act, &judged) {
                (Act::Hostile(_), Ok(())) => hostile |= 1 << signer,
                (Act::Genuine(_), Ok(())) => proptest::prop_assert_eq!(hostile & named, 0),
                (Act::Genuine(_), Err(Error::Older { found, locked })) => {
                    proptest::prop_assert_ne!(hostile & named, 0);
                    proptest::prop_assert_eq!((*found, *locked), (number, u64::MAX));
                }
                (act, judged) => proptest::prop_assert!(false, "{act:?}: {judged:?}"),
            }
            if judged.is_ok() {
                locks.push(list.locked().expect("its lock"));
            }
        }
    }
}

/// Verifies: REQ-SIGN-159. Technique: boundary. Oracle: specification.
///
/// The build's instant against the signer's certificate's validity, RFC
/// 5280's `notBefore` and `notAfter` both included (section 4.1.2.5): the
/// second before the first, the first, the last and the second after it.
/// The list's next update is moved to the signer's last second, so that the
/// signer alone decides; a refusal names the certificate and its day (the
/// coordinator's ruling of 2026-12-28).
#[test]
fn a_list_is_current_only_while_its_signer_s_certificate_is_valid() {
    let mut lotl = lotl();
    let signer = lotl.signature.signer.clone();
    let from = signer.not_before().expect("its notBefore");
    let until = signer.not_after().expect("its notAfter");
    lotl.territory.issue.next_update = Some(Instant(until));
    let named = format!(
        "{} (SHA-256 {})",
        signer.subject(),
        atomos_hexadecimal::encode(signer.fingerprint().expect("a fingerprint"))
    );
    assert!(lotl.current(Instant(from), &[]).is_ok());
    assert!(lotl.current(Instant(until), &[]).is_ok());
    let unborn = lotl
        .current(Instant(from - 1), &[])
        .expect_err("not yet valid");
    assert!(
        matches!(&unborn, Error::Unborn { signer, from: day } if *signer == named && *day == Instant(from)),
        "{}",
        said(&unborn)
    );
    assert!(
        said(&unborn).contains(&format!("{named} is valid only from {}", Instant(from))),
        "{}",
        said(&unborn)
    );
    let expired = lotl.current(Instant(until + 1), &[]).expect_err("expired");
    assert!(
        matches!(&expired, Error::Expired { signer, until: day } if *signer == named && *day == Instant(until)),
        "{}",
        said(&expired)
    );
    assert!(
        said(&expired).contains(&format!("{named} was valid only until {}", Instant(until))),
        "{}",
        said(&expired)
    );
}

/// The `openssl` command in `directory` with `arguments`: the signer a
/// list is re-signed by, apart from the verifier. Its output.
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

/// A signature scheme a list may be signed in: the `SignatureMethod`'s URI
/// (RFC 9231), the key the `openssl` command makes for it, the
/// digest it signs over, and, for ECDSA, the length of the curve's order.
struct Scheme {
    /// The URI.
    method: &'static str,
    /// `genpkey`'s options.
    key: &'static [&'static str],
    /// The digest.
    digest: Sha2,
    /// Whether it is RSASSA-PSS.
    pss: bool,
    /// For ECDSA, the bytes of each of `r` and `s`.
    halves: Option<usize>,
}

/// An RSA key of 2048 bits.
const RSA: &[&str] = &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"];

/// Every scheme the verifier names, and a key restricted to PSS (RFC 4055,
/// `id-RSASSA-PSS`) as Germany's list is signed with.
const SCHEMES: [Scheme; 9] = [
    Scheme {
        method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        key: RSA,
        digest: Sha2::Sha256,
        pss: false,
        halves: None,
    },
    Scheme {
        method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        key: RSA,
        digest: Sha2::Sha384,
        pss: false,
        halves: None,
    },
    Scheme {
        method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        key: RSA,
        digest: Sha2::Sha512,
        pss: false,
        halves: None,
    },
    Scheme {
        method: "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
        key: RSA,
        digest: Sha2::Sha256,
        pss: true,
        halves: None,
    },
    Scheme {
        method: "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
        key: &["-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048"],
        digest: Sha2::Sha384,
        pss: true,
        halves: None,
    },
    Scheme {
        method: "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
        key: RSA,
        digest: Sha2::Sha512,
        pss: true,
        halves: None,
    },
    Scheme {
        method: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        key: &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        digest: Sha2::Sha256,
        pss: false,
        halves: Some(32),
    },
    Scheme {
        method: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        key: &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        digest: Sha2::Sha384,
        pss: false,
        halves: Some(48),
    },
    Scheme {
        method: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
        key: &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"],
        digest: Sha2::Sha512,
        pss: false,
        halves: Some(66),
    },
];

/// Every digest a reference and a signing certificate may be digested by,
/// with its URI (RFC 9231, section 2.1.3; XML Encryption 1.0,
/// section 5.7.2).
const DIGESTS: [(&str, Sha2); 3] = [
    ("http://www.w3.org/2001/04/xmlenc#sha256", Sha2::Sha256),
    (
        "http://www.w3.org/2001/04/xmldsig-more#sha384",
        Sha2::Sha384,
    ),
    ("http://www.w3.org/2001/04/xmlenc#sha512", Sha2::Sha512),
];

/// `digest` as `openssl dgst` names it.
fn named(digest: Sha2) -> &'static str {
    match digest {
        Sha2::Sha256 => "sha256",
        Sha2::Sha384 => "sha384",
        Sha2::Sha512 => "sha512",
    }
}

/// `text` with the content of the element `open`'s `nth` occurrence, up to
/// `close`, made `content`.
fn filled(text: &str, open: &str, close: &str, nth: usize, content: &str) -> String {
    let start = text
        .match_indices(open)
        .nth(nth)
        .unwrap_or_else(|| panic!("{open} #{nth}"))
        .0
        + open.len();
    let end = start
        + text
            .get(start..)
            .and_then(|rest| rest.find(close))
            .unwrap_or_else(|| panic!("{close} after {open}"));
    format!(
        "{}{content}{}",
        text.get(..start).expect("before"),
        text.get(end..).expect("after")
    )
}

/// The first element of `document` named `name` in `uri`.
fn element<'d>(document: &'d Document, uri: &str, name: &str) -> &'d ElementNode {
    document
        .root
        .find(&|node| node.name == name && document.uri_of(node.namespace) == uri)
        .unwrap_or_else(|| panic!("{name}"))
}

/// The canonical form of `subset` of `text`, read as a list is.
fn canonical(text: &str, subset: impl Fn(&Document) -> Subset) -> Vec<u8> {
    let document = atomos_xml::document::read(text.as_bytes(), &list::BOUNDS).expect("read");
    exclusive(&document, subset(&document), &Inclusive::default()).expect("a subset")
}

/// A key the `openssl` command makes in `directory` for `scheme`, kept as
/// `key.pem`, and the DER of the certificate it issues itself for it.
fn certified_key(directory: &Path, scheme: &Scheme) -> Vec<u8> {
    std::fs::create_dir_all(directory).expect("a directory");
    let mut generating = vec!["genpkey", "-out", "key.pem"];
    generating.extend_from_slice(scheme.key);
    openssl_in(directory, &generating);
    openssl_in(
        directory,
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "key.pem",
            "-subj",
            "/CN=re-signer",
            "-days",
            "1",
            "-outform",
            "DER",
            "-out",
            "certificate.der",
        ],
    );
    std::fs::read(directory.join("certificate.der")).expect("the certificate")
}

/// The signature of `info` in `scheme` by the key in `directory`, as a
/// `SignatureValue` holds it: ECDSA's as `r || s`.
fn signed(directory: &Path, scheme: &Scheme, info: &[u8]) -> Vec<u8> {
    std::fs::write(directory.join("signed-info"), info).expect("written");
    let digest = format!("-{}", named(scheme.digest));
    let mgf1 = format!("rsa_mgf1_md:{}", named(scheme.digest));
    let mut signing = vec!["dgst", &digest, "-sign", "key.pem", "-out", "signature"];
    if scheme.pss {
        signing.extend([
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:digest",
            "-sigopt",
            &mgf1,
        ]);
    }
    signing.push("signed-info");
    openssl_in(directory, &signing);
    let mut value = std::fs::read(directory.join("signature")).expect("the signature");
    if let Some(halves) = scheme.halves {
        let (r, s) = public_key::ecdsa_integers(&value).expect("an ECDSA signature");
        value = Vec::new();
        for integer in [r, s] {
            value.resize(value.len() + halves - integer.len(), 0);
            value.extend(integer);
        }
    }
    value
}

/// Iceland's list re-signed in `scheme` by a key the `openssl` command
/// made in `directory`, its references digested by `reference` and its
/// signing certificate by `certified`; and the SHA-256 of the certificate
/// of that key, which the list names.
fn resigned(
    directory: &Path,
    scheme: &Scheme,
    reference: (&str, Sha2),
    certified: (&str, Sha2),
) -> (String, [u8; 32]) {
    let der = certified_key(directory, scheme);
    let mut text = String::from_utf8(fixture("is")).expect("UTF-8");
    for (from, to) in [
        (
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>"
                .to_owned(),
            format!("<ds:SignatureMethod Algorithm=\"{}\"/>", scheme.method),
        ),
        (
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>".to_owned(),
            format!("<ds:DigestMethod Algorithm=\"{}\"/>", reference.0),
        ),
    ] {
        assert!(text.contains(&from), "{from}");
        text = text.replace(&from, &to);
    }
    text = filled(
        &text,
        "<ds:X509Certificate>",
        "</ds:X509Certificate>",
        0,
        &base64::encode(&der),
    );
    let certificate_digest = base64::encode(&certified.1.of(SignatureFormat::Xades, &der));
    text = filled(
        &text,
        "<xades:CertDigest>",
        "</xades:CertDigest>",
        0,
        &format!(
            "<ds:DigestMethod Algorithm=\"{}\"/><ds:DigestValue>{certificate_digest}</ds:DigestValue>",
            certified.0
        ),
    );
    let listed = canonical(&text, |document| Subset {
        apex: None,
        omitted: Some(element(document, DSIG, "Signature").ordinal),
    });
    let properties = canonical(&text, |document| Subset {
        apex: Some(element(document, XADES, "SignedProperties").ordinal),
        omitted: None,
    });
    for (nth, bytes) in [listed, properties].iter().enumerate() {
        let value = base64::encode(&reference.1.of(SignatureFormat::Xades, bytes));
        text = filled(&text, "<ds:DigestValue>", "</ds:DigestValue>", nth, &value);
    }
    let info = canonical(&text, |document| Subset {
        apex: Some(element(document, DSIG, "SignedInfo").ordinal),
        omitted: None,
    });
    let value = signed(directory, scheme, &info);
    let tag = text.find("<ds:SignatureValue").expect("the value");
    let open = text
        .get(tag..)
        .and_then(|rest| rest.find('>'))
        .and_then(|length| text.get(tag..=tag + length))
        .expect("its tag")
        .to_owned();
    text = filled(
        &text,
        &open,
        "</ds:SignatureValue>",
        0,
        &base64::encode(&value),
    );
    (text, atomos_cryptography::digest::content(&der))
}

/// Verifies: REQ-SIGN-154. Technique: partition. Oracle: reference.
///
/// Every signature scheme a list may name (RFC 9231, sections 2.3.2 to 2.3.4,
/// 2.3.6 and 2.3.10) and every digest of a reference and of the
/// signing certificate, each believed end to end: Iceland's list re-signed
/// by the `openssl` command under each -- PKCS #1 v1.5 and PSS over SHA-256,
/// SHA-384 and SHA-512, PSS by a key restricted to it among them, and ECDSA
/// on P-256, P-384 and P-521 -- verifies against its new signer and no
/// other. A URI mapped to another padding, digest or curve than its own
/// leaves its signature unverified.
#[test]
fn every_scheme_and_digest_a_list_may_be_signed_in_verifies_end_to_end() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("trusted-list-schemes");
    for (at, scheme) in SCHEMES.iter().enumerate() {
        let reference = DIGESTS[at % DIGESTS.len()];
        let certified = DIGESTS[(at + 1) % DIGESTS.len()];
        let (text, signer) = resigned(&base.join(at.to_string()), scheme, reference, certified);
        let document = atomos_xml::document::read(text.as_bytes(), &list::BOUNDS).expect("read");
        let verified = signature::verified(&document, &Signers(vec![signer]))
            .unwrap_or_else(|error| panic!("{}: {}", scheme.method, atomos_error::said(&error)));
        assert_eq!(
            verified.signer.fingerprint().expect("a fingerprint"),
            signer,
            "{}",
            scheme.method
        );
        let refused =
            signature::verified(&document, &Signers(vec![[0; 32]])).expect_err("another signer");
        assert!(
            matches!(refused, signature::Error::Untrusted { .. }),
            "{}: {}",
            scheme.method,
            atomos_error::said(&refused)
        );
    }
}
