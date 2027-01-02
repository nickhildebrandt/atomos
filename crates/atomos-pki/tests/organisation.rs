// SPDX-License-Identifier: Apache-2.0

//! An organisation's authority (D-20261223-0652-4, D-20261224-1413-11):
//! every refusal of its reader, a partition of what a project may give;
//! and the anchor and cross-certificate that hold it to the project's
//! domain, judged by OpenSSL's verifier -- the oracle every program that
//! reads the machine's bundle is: a server's certificate the authority
//! issued for a name under the domain verifies, one for a name outside it
//! does not, and without the pair -- the breaker, the constraint taken away
//! -- both do.

use std::path::Path;

use atomos_cryptography::certificate::{self, Certificate, ExtendedKeyUsage, Issuer, Verification};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::organisation::{Authority, Constrained, Refused, STRENGTH, Unkept};
use atomos_pki::profile::{self, BACKDATING, DAY, Profile};
use atomos_testkit::decision_table::{Condition, judge};
use proptest::prelude::*;

/// 2026-12-22 00:00:00 UTC.
const NOW: i64 = 1_797_897_600;

/// The project domain of these tests.
fn office() -> ProjectDomain {
    ProjectDomain::read("office.example.com").expect("a domain")
}

/// `bytes` in upper-case hexadecimal, a colon between each two digits.
fn paired(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode_upper_separated(bytes, ':')
}

/// An organisation's root of a key of `kind`, named `name`, valid from a
/// day before [`NOW`] until `until`, under no name constraint -- as the
/// Web PKI's authorities are -- with its key.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn root_of(kind: Kind, name: &str, until: i64) -> (Certificate, PrivateKey) {
    let key =
        PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(kind)).expect("a key");
    let certificate = profile::issue(
        &Profile::WorldAuthority { name },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        NOW - DAY,
        until,
    )
    .expect("a root");
    (certificate, key)
}

/// The organisation's root of these tests: P-384, ten years.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn organisation_root() -> (Certificate, PrivateKey) {
    root_of(Kind::EcdsaP384, "Example Office Root", NOW + 3650 * DAY)
}

/// A server's certificate for `name` that `root` issued.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn server(root: &(Certificate, PrivateKey), name: &str) -> Certificate {
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    profile::issue(
        &Profile::WorldServer {
            name,
            names: &[name],
        },
        &key.public().expect("public"),
        Issuer::Authority(&root.0, &root.1),
        NOW - DAY,
        NOW + 30 * DAY,
    )
    .expect("a server's certificate")
}

/// Whether `leaf` verifies for its name `name` with `intermediates`
/// above it, to `anchors` alone, as a TLS server's.
fn verifies(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    name: &str,
) -> bool {
    certificate::verify(
        leaf,
        intermediates,
        anchors,
        &Verification {
            at: Some(NOW),
            usage: Some(ExtendedKeyUsage::Server),
            host: Some(name),
        },
    )
    .is_ok()
}

/// Whether `GnuTLS`'s verifier takes `chain`, its leaf first, for `name` at
/// [`NOW`], trusting the certificates of `trusted` ([`certtool_takes`]).
fn gnutls_verifies(chain: &[&Certificate], trusted: &[&Certificate], name: &str) -> bool {
    let directory = tempfile::tempdir().expect("a directory");
    let write = |file: &str, certificates: &[&Certificate]| {
        let pem: String = certificates
            .iter()
            .map(|certificate| certificate.pem().expect("PEM"))
            .collect();
        std::fs::write(directory.path().join(file), pem).expect("written");
    };
    write("trusted.pem", trusted);
    write("chain.pem", chain);
    certtool_takes(
        directory.path(),
        "trusted.pem",
        "chain.pem",
        Asked::Host(name),
    )
}

/// What `pem` is refused with, said.
fn refused(pem: &str) -> Refused {
    Authority::read(pem, NOW).expect_err("refused")
}

/// Verifies: an authority is read with its name, its fingerprint as a
/// browser shows it, and its end. Technique: specification-based. Oracle:
/// the certificate's own subject, SHA-256 and `notAfter`.
#[test]
fn an_authority_is_read_with_its_name_fingerprint_and_end() {
    let (root, _) = organisation_root();
    let pem = root.pem().expect("PEM");
    let authority = Authority::read(&pem, NOW).expect("an authority");
    assert_eq!(authority.name(), "Example Office Root");
    assert_eq!(authority.ends(), NOW + 3650 * DAY);
    let digest = root.fingerprint().expect("a fingerprint");
    assert_eq!(authority.fingerprint(), paired(&digest));
    assert_eq!(authority.fingerprint().len(), 32 * 3 - 1);
    assert_eq!(
        authority.certificate().der().expect("DER"),
        root.der().expect("DER")
    );

    // An authority with no common name is named by its fingerprint: a
    // fixture the `openssl` command made, as no profile makes one.
    let nameless = include_str!("fixtures/organisation/nameless-root.pem");
    let authority = Authority::read(nameless, NOW).expect("an authority");
    assert_eq!(
        authority.name(),
        format!("the authority {}", authority.fingerprint())
    );
}

/// Verifies: what is no authority to trust is refused, saying why.
/// Technique: equivalence classes of what a project may give -- a private
/// key beside it (each label that ends in PRIVATE KEY), a block of another
/// kind, no certificate, two, a block OpenSSL cannot read, a certificate
/// that is no authority, one that has ended, one whose key is weaker than
/// the floor -- each alone, with the boundary of the floor on either side.
/// Oracle: the reader's specification (the brief's four refusals).
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn what_is_no_authority_to_trust_is_refused_saying_why() {
    let (root, _) = organisation_root();
    let pem = root.pem().expect("PEM");
    for label in ["PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
        let given = format!("{pem}-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
        assert!(
            matches!(refused(&given), Refused::PrivateKey { label: ref said } if said == label),
            "{label}"
        );
    }
    let crl = format!("{pem}-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n");
    assert!(matches!(refused(&crl), Refused::Other { ref label } if label == "X509 CRL"));
    assert!(matches!(
        refused("no certificate"),
        Refused::NotOne { found: 0 }
    ));
    let other = root_of(Kind::EcdsaP384, "Another Root", NOW + DAY).0;
    let two = format!("{pem}{}", other.pem().expect("PEM"));
    assert!(matches!(refused(&two), Refused::NotOne { found: 2 }));
    let unreadable = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert!(matches!(refused(unreadable), Refused::Unread(_)));

    let signer_key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let signer = profile::issue(
        &Profile::SecureBootSigner {
            name: "Not An Authority",
        },
        &signer_key.public().expect("public"),
        Issuer::Itself(&signer_key),
        NOW - DAY,
        NOW + DAY,
    )
    .expect("a leaf");
    let said = refused(&signer.pem().expect("PEM"));
    assert!(matches!(said, Refused::NotAuthority { ref name } if name == "Not An Authority"));
    assert!(
        said.to_string().contains("not a certificate authority"),
        "{said}"
    );

    let ended = root_of(Kind::EcdsaP384, "Ended Root", NOW - 1).0;
    let said = refused(&ended.pem().expect("PEM"));
    assert!(matches!(said, Refused::Expired { ref name, .. } if name == "Ended Root"));
    // Its last second still counts.
    let ending = root_of(Kind::EcdsaP384, "Ending Root", NOW).0;
    Authority::read(&ending.pem().expect("PEM"), NOW).expect("valid to its last second");

    let weak = root_of(Kind::Rsa(RsaBits::B2048), "Weak Root", NOW + DAY).0;
    let said = refused(&weak.pem().expect("PEM"));
    assert!(matches!(said, Refused::Weak { bits: 112, .. }), "{said}");
    assert!(
        said.to_string()
            .contains(&format!("{STRENGTH} at the least")),
        "{said}"
    );
    let strong = root_of(Kind::Rsa(RsaBits::B3072), "Strong Root", NOW + DAY).0;
    Authority::read(&strong.pem().expect("PEM"), NOW).expect("128 bits are the floor");
}

/// Verifies: held by its pair, the authority vouches for the domain and
/// every name below it, and for nothing outside -- a public name, a
/// sibling, a suffix of the domain's text -- while trusted itself, the
/// constraint taken away, it vouches for all of them. Technique:
/// equivalence classes of names, with the breaker. Oracle: OpenSSL's
/// verifier, which every program reading the machine's bundle shares the
/// rule of (RFC 5280, 4.2.1.10).
#[test]
fn held_by_its_pair_the_authority_vouches_for_the_domain_alone() {
    let organisation = organisation_root();
    let authority =
        Authority::read(&organisation.0.pem().expect("PEM"), NOW).expect("an authority");
    let pair = authority.constrained(&office(), NOW).expect("a pair");
    let anchors = [pair.anchor().clone()];
    let crossed = [pair.cross().clone()];
    for inside in [
        "office.example.com",
        "wiki.office.example.com",
        "a.b.office.example.com",
    ] {
        let leaf = server(&organisation, inside);
        assert!(verifies(&leaf, &crossed, &anchors, inside), "{inside}");
    }
    for outside in [
        "www.example.org",
        "example.com",
        "shop.example.com",
        "evil-office.example.com",
    ] {
        let leaf = server(&organisation, outside);
        assert!(!verifies(&leaf, &crossed, &anchors, outside), "{outside}");
        // The breaker: the authority trusted as it is.
        assert!(
            verifies(&leaf, &[], std::slice::from_ref(&organisation.0), outside),
            "{outside}"
        );
    }
    // Nothing else stands in for the authority: another's server, signed
    // by another key of the same name, does not chain through the pair.
    let impostor = root_of(Kind::EcdsaP384, "Example Office Root", NOW + DAY);
    let leaf = server(&impostor, "wiki.office.example.com");
    assert!(!verifies(
        &leaf,
        &crossed,
        &anchors,
        "wiki.office.example.com"
    ));
}

/// Verifies: the pair says what the profiles make it -- the anchor signed
/// by itself, an authority permitting the domain; the cross-certificate of
/// the authority's subject, key, key identifier and path length, issued by
/// the anchor, within the authority's days. Technique: specification-based.
/// Oracle: the certificates as OpenSSL reads them back.
#[test]
fn the_pair_carries_the_authority_s_subject_key_and_days_under_the_anchor() {
    let organisation = organisation_root();
    let authority =
        Authority::read(&organisation.0.pem().expect("PEM"), NOW).expect("an authority");
    let pair = authority.constrained(&office(), NOW).expect("a pair");
    let (anchor, cross) = (pair.anchor(), pair.cross());
    assert!(anchor.signed_itself().expect("read"));
    assert!(anchor.is_authority());
    assert_eq!(anchor.path_length(), None);
    // Named for the authority and the domain alone: the first ten bytes
    // of the framed SHA-256 of the authority's fingerprint and the domain.
    let digest = atomos_cryptography::digest::framed(
        "the constraint anchor of an organisation's authority and a domain",
        &[
            &organisation.0.fingerprint().expect("its fingerprint"),
            b"office.example.com",
        ],
    );
    assert_eq!(
        anchor.subject_common_name(),
        Some(format!("atomos constraint {}", paired(&digest[..10])))
    );
    assert!(cross.signed_by(anchor).expect("read"));
    assert!(cross.is_authority());
    assert_eq!(cross.path_length(), organisation.0.path_length());
    assert_eq!(
        cross.subject_common_name(),
        organisation.0.subject_common_name()
    );
    assert_eq!(
        cross.public_key().and_then(|key| key.der()).expect("a key"),
        organisation
            .0
            .public_key()
            .and_then(|key| key.der())
            .expect("a key")
    );
    assert_eq!(cross.not_before().expect("read"), NOW - BACKDATING);
    assert_eq!(
        cross.not_after().expect("read"),
        profile::root_until(NOW - BACKDATING).min(NOW + 3650 * DAY)
    );
    assert_eq!(
        anchor.not_after().expect("read"),
        cross.not_after().expect("read")
    );
}

/// Verifies: a kept pair is read back as its authority's for its domain,
/// and one of another authority, another domain, another anchor's, one
/// whose name constraints are not those that hold the authority -- an
/// anchor of the same name with none, a cross-certificate wider than the
/// domain -- or none is refused. Technique: equivalence classes. Oracle:
/// the pair as written.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn a_kept_pair_is_read_back_as_its_authority_s_and_another_is_refused() {
    let organisation = organisation_root();
    let authority =
        Authority::read(&organisation.0.pem().expect("PEM"), NOW).expect("an authority");
    let pair = authority.constrained(&office(), NOW).expect("a pair");
    let kept = pair.pem().expect("PEM");
    let read = Constrained::read(&kept, &authority, &office(), NOW).expect("read back");
    assert_eq!(read.pem().expect("PEM"), kept);

    let another =
        Authority::read(&organisation_root().0.pem().expect("PEM"), NOW).expect("an authority");
    assert!(matches!(
        Constrained::read(&kept, &another, &office(), NOW),
        Err(Unkept::Another { .. })
    ));
    let elsewhere = ProjectDomain::read("example.net").expect("a domain");
    assert!(matches!(
        Constrained::read(&kept, &authority, &elsewhere, NOW),
        Err(Unkept::Another { .. })
    ));
    // The cross-certificate of one pair under the anchor of another.
    let second = authority.constrained(&office(), NOW).expect("a pair");
    let mixed = format!(
        "{}{}",
        second.anchor().pem().expect("PEM"),
        pair.cross().pem().expect("PEM")
    );
    assert!(matches!(
        Constrained::read(&mixed, &authority, &office(), NOW),
        Err(Unkept::Another { .. })
    ));
    // A pair laid over the kept one by someone holding a key: the anchor of
    // its name, signed by itself, without the domain's constraint, or with
    // it over a cross-certificate that permits a wider domain.
    let name = pair.anchor().subject_common_name().expect("its name");
    let forging_key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let wider = ProjectDomain::read("example.com").expect("a domain");
    let wide = wider.held(None).expect("held");
    let held = authority.held(&office()).expect("held");
    for (anchor_profile, constraints) in [
        (Profile::WorldAuthority { name: &name }, held.der()),
        (
            Profile::ConstraintAnchor {
                domain: &office(),
                name: &name,
            },
            wide.der(),
        ),
    ] {
        let anchor = profile::issue(
            &anchor_profile,
            &forging_key.public().expect("public"),
            Issuer::Itself(&forging_key),
            NOW - DAY,
            NOW + 365 * DAY,
        )
        .expect("an anchor");
        let cross = profile::issue(
            &Profile::CrossCertificate {
                of: &organisation.0,
                constraints,
            },
            &organisation.0.public_key().expect("its key"),
            Issuer::Authority(&anchor, &forging_key),
            NOW - DAY,
            NOW + 365 * DAY,
        )
        .expect("a cross-certificate");
        let forged = format!(
            "{}{}",
            anchor.pem().expect("PEM"),
            cross.pem().expect("PEM")
        );
        let refused = Constrained::read(&forged, &authority, &office(), NOW).map(|_| ());
        assert!(
            matches!(&refused, Err(Unkept::Another { why }) if why.contains("name constraints")),
            "{refused:?}"
        );
    }
    let malformed = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for unread in [
        "",
        "no certificate",
        malformed,
        &pair.anchor().pem().expect("PEM"),
    ] {
        assert!(matches!(
            Constrained::read(unread, &authority, &office(), NOW),
            Err(Unkept::Unread)
        ));
    }
    let three = format!("{kept}{}", pair.anchor().pem().expect("PEM"));
    assert!(matches!(
        Constrained::read(&three, &authority, &office(), NOW),
        Err(Unkept::Unread)
    ));
    // Read once it ended: refused, saying when.
    let ended = pair.cross().not_after().expect("its end");
    assert!(matches!(
        Constrained::read(&kept, &authority, &office(), ended),
        Err(Unkept::Ended { ended: when }) if when == ended
    ));
    assert!(Constrained::read(&kept, &authority, &office(), ended - 1).is_ok());
}

/// Verifies: an authority of the longest name a common name takes, under a
/// long domain, is held to it all the same -- the anchor's name within the
/// sixty-four characters X.520 allows a common name, where the authority's
/// name and the domain together are well past them.
/// Technique: boundary values of the names' lengths. Oracle: OpenSSL, which
/// refuses a longer common name, and the pair read back.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn an_authority_of_a_long_name_under_a_long_domain_is_held_to_it() {
    let long =
        ProjectDomain::read("a-rather-long-subdomain-of-the-organisation.offices.example.com")
            .expect("a domain");
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let name = "Example Enterprise Root Certification Authority of the West Wing";
    assert_eq!(name.len(), 64);
    let named = profile::issue(
        &Profile::WorldAuthority { name },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        NOW - DAY,
        NOW + 365 * DAY,
    );
    let authority =
        Authority::read(&named.expect("a root").pem().expect("PEM"), NOW).expect("an authority");
    let pair = authority.constrained(&long, NOW).expect("a pair");
    let anchor = pair.anchor().subject_common_name().expect("a name");
    assert!(anchor.len() <= 64, "{anchor}");
    let kept = pair.pem().expect("PEM");
    assert!(Constrained::read(&kept, &authority, &long, NOW).is_ok());
}

/// Verifies: a pair made for an authority that ends past the anchor's own
/// bound ends at the bound, the policy's root's; and one that began long
/// before is backdated an hour from when the pair is made, never further.
/// Technique: boundary values of the lifetime. Oracle: the profile's
/// bounds (decision 0346; `profile::root_until`).
#[test]
fn the_pair_lives_within_the_authority_s_days_and_the_anchor_s_bound() {
    let long = root_of(Kind::EcdsaP384, "Long Root", NOW + 20 * 3650 * DAY);
    let authority = Authority::read(&long.0.pem().expect("PEM"), NOW).expect("an authority");
    let pair = authority.constrained(&office(), NOW).expect("a pair");
    let from = NOW - BACKDATING;
    assert_eq!(pair.anchor().not_before().expect("read"), from);
    assert_eq!(
        pair.anchor().not_after().expect("read"),
        profile::root_until(from)
    );
    assert_eq!(
        pair.cross().not_after().expect("read"),
        profile::root_until(from)
    );
}

/// Verifies: a cross-certificate lies within its authority's own days --
/// it begins no earlier and ends no later -- or is refused, saying so.
/// Technique: boundary values of either end, a second past each. Oracle:
/// the authority's dates as issued.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn a_cross_certificate_beyond_its_authority_s_days_is_refused() {
    let (root, _) = root_of(Kind::EcdsaP384, "Short Root", NOW + 30 * DAY);
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let anchor = profile::issue(
        &Profile::ConstraintAnchor {
            domain: &office(),
            name: "atomos constraint of these tests",
        },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        NOW - DAY,
        NOW + 365 * DAY,
    )
    .expect("an anchor");
    let held = office().held(None).expect("held");
    let crossed = |from: i64, until: i64| {
        profile::issue(
            &Profile::CrossCertificate {
                of: &root,
                constraints: held.der(),
            },
            &root.public_key().expect("its key"),
            Issuer::Authority(&anchor, &key),
            from,
            until,
        )
    };
    for (from, until) in [(NOW - DAY - 1, NOW + DAY), (NOW, NOW + 30 * DAY + 1)] {
        let Err(refused) = crossed(from, until) else {
            panic!("a cross-certificate from {from} to {until} was issued");
        };
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("a cross-certificate lies within its authority's own dates"),
            "{said}"
        );
    }
    crossed(NOW - DAY, NOW + 30 * DAY).expect("within its days");
}

/// An organisation's root whose own name constraints are those of the
/// project's root for `subtree`, and its key.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn rooted_within(subtree: &str, name: &str) -> (Certificate, PrivateKey) {
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let domain = ProjectDomain::read(subtree).expect("a domain");
    let root = profile::issue(
        &Profile::Root {
            domain: &domain,
            name,
        },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        NOW - DAY,
        NOW + 365 * DAY,
    )
    .expect("a root");
    (root, key)
}

/// An organisation's root that excludes `hr.office.example.com` and
/// permits every other name, and its key: made by the `openssl` command,
/// as no profile makes one.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn excluding_root() -> (Certificate, PrivateKey) {
    let directory = tempfile::tempdir().expect("a directory");
    let made = atomos_testkit::run::command("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "root.pem",
            "-subj",
            "/CN=Excluding Root",
            "-not_before",
            "20261201000000Z",
            "-not_after",
            "20271201000000Z",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "nameConstraints=critical,excluded;DNS:hr.office.example.com",
        ])
        .current_dir(directory.path())
        .output()
        .expect("openssl runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let read = |file: &str| std::fs::read(directory.path().join(file)).expect("written");
    (
        Certificate::read_pem(&read("root.pem")).expect("a root"),
        PrivateKey::read_pem(&read("key.pem")).expect("its key"),
    )
}

/// The breaker of the cross-certificate's constraint: an anchor of the
/// domain made as the pair's is, its key at hand, and below it a
/// cross-certificate of `organisation` that carries the authority's own
/// constraints as written, not the domain's.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn crossed_by_its_own(organisation: &Certificate) -> (Certificate, Certificate) {
    let anchor_key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let anchor = profile::issue(
        &Profile::ConstraintAnchor {
            domain: &office(),
            name: "Breaker Anchor",
        },
        &anchor_key.public().expect("its public half"),
        Issuer::Itself(&anchor_key),
        NOW - DAY,
        NOW + DAY,
    )
    .expect("an anchor");
    let unheld = profile::issue(
        &Profile::CrossCertificate {
            of: organisation,
            constraints: organisation
                .name_constraints()
                .expect("read")
                .expect("its own"),
        },
        &organisation.public_key().expect("its key"),
        Issuer::Authority(&anchor, &anchor_key),
        NOW - DAY,
        NOW + DAY,
    )
    .expect("a cross-certificate");
    (anchor, unheld)
}

/// Verifies: an authority that carries name constraints of its own is held
/// to what they and the domain hold in common -- the domain where its own
/// are wider, as they permit, and never beyond what it excludes -- by the
/// cross-certificate itself, so that a verifier that takes the
/// cross-certificate as its anchor, as `GnuTLS` does, holds a chain there as
/// OpenSSL does through the anchor. Technique: equivalence classes of an
/// authority's own constraints (wider, excluding alone), each with a name
/// inside, one its own take and the domain does not, and one outside both;
/// the breaker, a cross-certificate of the authority's own constraints.
/// Oracle: OpenSSL's and `GnuTLS`'s verifiers.
#[test]
fn an_authority_of_its_own_constraints_is_held_within_both_by_every_verifier() {
    let wide = rooted_within("example.com", "Wide Root");
    let excluding = excluding_root();
    for (organisation, outside) in [
        (&wide, ["shop.example.com", "www.example.net"]),
        (&excluding, ["hr.office.example.com", "www.example.net"]),
    ] {
        let inside = "intranet.office.example.com";
        let authority =
            Authority::read(&organisation.0.pem().expect("PEM"), NOW).expect("an authority");
        assert_eq!(
            authority.held(&office()).expect("held").names(),
            ["office.example.com"]
        );
        let pair = authority.constrained(&office(), NOW).expect("a pair");
        let trusted = [pair.anchor(), pair.cross()];
        let between = [pair.cross().clone()];
        let anchored = [pair.anchor().clone()];
        let leaf = server(organisation, inside);
        assert!(
            verifies(&leaf, &between, &anchored, inside),
            "OpenSSL, {inside}"
        );
        assert!(
            gnutls_verifies(&[&leaf], &trusted, inside),
            "GnuTLS, {inside}"
        );
        for name in outside {
            let leaf = server(organisation, name);
            assert!(
                !verifies(&leaf, &between, &anchored, name),
                "OpenSSL, {name}"
            );
            assert!(!gnutls_verifies(&[&leaf], &trusted, name), "GnuTLS, {name}");
        }
    }
    // The breaker: what the authority's own constraints take, GnuTLS takes
    // once the cross-certificate carries them as written.
    let leaf = server(&wide, "shop.example.com");
    let (anchor, unheld) = crossed_by_its_own(&wide.0);
    assert!(
        gnutls_verifies(&[&leaf], &[&anchor, &unheld], "shop.example.com"),
        "the breaker"
    );
}

/// Verifies: an authority whose own name constraints leave no name of the
/// domain is refused, saying so. Technique: the class of constraints beside
/// the domain alone. Oracle: the sentence.
#[test]
fn an_authority_whose_own_constraints_leave_nothing_of_the_domain_is_refused() {
    let elsewhere = rooted_within("example.net", "Elsewhere Root");
    let authority = Authority::read(&elsewhere.0.pem().expect("PEM"), NOW).expect("an authority");
    let refused = authority
        .constrained(&office(), NOW)
        .map(|_| ())
        .expect_err("nothing in common");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("its own name constraints permit no name within office.example.com"),
        "{said}"
    );
}

/// What a leaf of the decision table is asked for beside its chain, as a
/// program asks a verifier: nothing, a host's name, a mailbox, an address.
#[derive(Debug, Clone, Copy)]
enum Asked<'a> {
    /// Its chain alone.
    Nothing,
    /// A host's name: `-verify_hostname`, `--verify-hostname`.
    Host(&'a str),
    /// A mailbox: `-verify_email`, `--verify-email`.
    Mail(&'a str),
    /// An address: `-verify_ip`, and `GnuTLS`'s `--verify-hostname`.
    Address(&'a str),
}

/// One form of name an end entity of the organisation's authority can
/// carry -- a row of the decision table -- and what each library does with
/// it under the pair: whether OpenSSL takes it, whether `GnuTLS` does.
struct Form {
    /// The row, as a finding names it.
    name: &'static str,
    /// Its subject, as `openssl req -subj` writes one.
    subject: &'static str,
    /// Its `subjectAltName`, as OpenSSL's configuration writes one.
    names: Option<&'static str>,
    /// What a program asks of it.
    asked: Asked<'static>,
    /// Whether OpenSSL takes it through the pair, in every way of trusting
    /// it.
    openssl: bool,
    /// Whether `GnuTLS` takes it through the pair, in every way.
    gnutls: bool,
}

/// The decision table of name forms under the pair (RFC 5280, 4.2.1.10;
/// RFC 8398, 6; RFC 9525, 7.6), each outcome as the two libraries'
/// documented rules give it and as measured on OpenSSL 3.5.10 and `GnuTLS`
/// 3.8.9 (projectroots2's probes 3 to 5, 2027-01-01): what
/// the pair holds to the domain -- DNS names, a common name with a dot
/// written as a host's name (a wildcard one OpenSSL takes unconstrained,
/// decision 0391's record says), addresses, URIs in OpenSSL, mailboxes in the subject's alternative names
/// and its `emailAddress`, an `SmtpUTF8Mailbox` in OpenSSL -- refused
/// outside it and taken within; what neither holds to any subtree -- a
/// common name without a dot in OpenSSL, the subject's name, an SRV-ID,
/// another `otherName`, a URI and an `SmtpUTF8Mailbox` in `GnuTLS` --
/// taken wherever it points, as decision 0391's record says; and two
/// refusals within: `GnuTLS`'s of a common name that is no name of the
/// domain, where no DNS name stands beside it, held to the DNS subtree,
/// and OpenSSL's of a URI of no host.
const FORMS: [Form; 30] = [
    Form {
        name: "a DNS name within",
        subject: "/CN=wiki.office.example.com",
        names: Some("DNS:wiki.office.example.com"),
        asked: Asked::Host("wiki.office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a DNS name outside",
        subject: "/CN=www.example.org",
        names: Some("DNS:www.example.org"),
        asked: Asked::Host("www.example.org"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a DNS name whose text ends in the domain's, a label apart",
        subject: "/CN=xoffice.example.com",
        names: Some("DNS:xoffice.example.com"),
        asked: Asked::Host("xoffice.example.com"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "the DNS name the domain lies below",
        subject: "/CN=example.com",
        names: Some("DNS:example.com"),
        asked: Asked::Host("example.com"),
        openssl: false,
        gnutls: false,
    },
    // x509-limbo's rfc5280::nc::nc-permits-invalid-dns-san: a DNS name of
    // a leading dot, no host's name, which both take as text within.
    Form {
        name: "a DNS name of a leading dot within",
        subject: "/O=Example",
        names: Some("DNS:.office.example.com"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a DNS name of a leading dot outside",
        subject: "/O=Example",
        names: Some("DNS:.example.org"),
        asked: Asked::Nothing,
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a common name with a dot within, no alternative name",
        subject: "/CN=wiki.office.example.com",
        names: None,
        asked: Asked::Host("wiki.office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a common name with a dot outside, no alternative name",
        subject: "/CN=www.example.org",
        names: None,
        asked: Asked::Host("www.example.org"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a common name without a dot, no alternative name",
        subject: "/CN=intranet",
        names: None,
        asked: Asked::Host("intranet"),
        openssl: true,
        gnutls: false,
    },
    Form {
        name: "a common name that is an address, no alternative name",
        subject: "/CN=192.0.2.1",
        names: None,
        asked: Asked::Nothing,
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "an IPv4 address",
        subject: "/O=Example",
        names: Some("IP:192.0.2.1"),
        asked: Asked::Address("192.0.2.1"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "an IPv6 address",
        subject: "/O=Example",
        names: Some("IP:2001:db8::1"),
        asked: Asked::Address("2001:db8::1"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a URI of the domain's host",
        subject: "/O=Example",
        names: Some("URI:https://office.example.com/"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a URI of a host below the domain",
        subject: "/O=Example",
        names: Some("URI:https://wiki.office.example.com/"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a URI outside",
        subject: "/O=Example",
        names: Some("URI:https://www.example.org/"),
        asked: Asked::Nothing,
        openssl: false,
        gnutls: true,
    },
    Form {
        name: "a URI of a host whose text ends in the domain's, a label apart",
        subject: "/O=Example",
        names: Some("URI:https://xoffice.example.com/"),
        asked: Asked::Nothing,
        openssl: false,
        gnutls: true,
    },
    Form {
        name: "a URI of no host",
        subject: "/O=Example",
        names: Some("URI:urn:uuid:0b1a2c3d-0000-4000-8000-000000000000"),
        asked: Asked::Nothing,
        openssl: false,
        gnutls: true,
    },
    Form {
        name: "a mailbox at the domain's host",
        subject: "/O=Example",
        names: Some("email:ada@office.example.com"),
        asked: Asked::Mail("ada@office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a mailbox at a host below the domain",
        subject: "/O=Example",
        names: Some("email:ada@mail.office.example.com"),
        asked: Asked::Mail("ada@mail.office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a mailbox outside",
        subject: "/O=Example",
        names: Some("email:ada@evil.example.org"),
        asked: Asked::Mail("ada@evil.example.org"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a mailbox at a host whose text ends in the domain's, a label apart",
        subject: "/O=Example",
        names: Some("email:ada@xoffice.example.com"),
        asked: Asked::Mail("ada@xoffice.example.com"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a mailbox within in the subject's emailAddress, no alternative name",
        subject: "/O=Example/emailAddress=ada@office.example.com",
        names: None,
        asked: Asked::Mail("ada@office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a mailbox outside in the subject's emailAddress, no alternative name",
        subject: "/O=Example/emailAddress=ada@evil.example.org",
        names: None,
        asked: Asked::Mail("ada@evil.example.org"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "an SmtpUTF8Mailbox within",
        subject: "/O=Example",
        names: Some("otherName:1.3.6.1.5.5.7.8.9;UTF8:\u{fc}@office.example.com"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "an SmtpUTF8Mailbox outside",
        subject: "/O=Example",
        names: Some("otherName:1.3.6.1.5.5.7.8.9;UTF8:\u{fc}@evil.example.org"),
        asked: Asked::Nothing,
        openssl: false,
        gnutls: true,
    },
    Form {
        name: "an SRV-ID within",
        subject: "/O=Example",
        names: Some("otherName:1.3.6.1.5.5.7.8.7;IA5STRING:_xmpp-client.office.example.com"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "an SRV-ID outside",
        subject: "/O=Example",
        names: Some("otherName:1.3.6.1.5.5.7.8.7;IA5STRING:_xmpp-client.example.org"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "an XmppAddr outside",
        subject: "/O=Example",
        names: Some("otherName:1.3.6.1.5.5.7.8.5;UTF8:ada@evil.example.org"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a subject's name of another organisation beside a DNS name within",
        subject: "/C=DE/O=Some Bank AG/CN=wiki.office.example.com",
        names: Some("DNS:wiki.office.example.com"),
        asked: Asked::Host("wiki.office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a person's common name beside a mailbox within",
        subject: "/CN=Ada Lovelace",
        names: Some("email:ada@office.example.com"),
        asked: Asked::Mail("ada@office.example.com"),
        openssl: true,
        gnutls: false,
    },
];

/// How a library is given the certificates it trusts: the pair, in each
/// way a program meets it, or the organisation's authority itself -- the
/// breaker, the constraint taken away, and the oracle of what the
/// authority's own constraints hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verifier {
    /// OpenSSL trusting the anchor, the cross-certificate beside the chain.
    OpensslAnchor,
    /// OpenSSL trusting both, as a store of the machine's.
    OpensslStore,
    /// OpenSSL trusting the cross-certificate alone, a partial chain.
    OpensslPartial,
    /// `GnuTLS` trusting both, as a store of the machine's.
    GnutlsStore,
    /// `GnuTLS` trusting the anchor, the cross-certificate in the chain.
    GnutlsAnchor,
    /// OpenSSL trusting the organisation's authority itself.
    OpensslAuthority,
    /// `GnuTLS` trusting the organisation's authority itself.
    GnutlsAuthority,
}

impl Verifier {
    /// Every way, those of the pair first.
    const ALL: [Self; 7] = [
        Self::OpensslAnchor,
        Self::OpensslStore,
        Self::OpensslPartial,
        Self::GnutlsStore,
        Self::GnutlsAnchor,
        Self::OpensslAuthority,
        Self::GnutlsAuthority,
    ];

    /// The ways of the pair alone.
    const PAIR: [Self; 5] = [
        Self::OpensslAnchor,
        Self::OpensslStore,
        Self::OpensslPartial,
        Self::GnutlsStore,
        Self::GnutlsAnchor,
    ];

    /// What it is, as a finding names it.
    const fn said(self) -> &'static str {
        match self {
            Self::OpensslAnchor => "OpenSSL trusting the anchor, the cross-certificate beside",
            Self::OpensslStore => "OpenSSL trusting both, as the machine's store",
            Self::OpensslPartial => "OpenSSL trusting the cross-certificate alone",
            Self::GnutlsStore => "GnuTLS trusting both, as the machine's store",
            Self::GnutlsAnchor => "GnuTLS trusting the anchor, the cross-certificate in the chain",
            Self::OpensslAuthority => "OpenSSL trusting the authority itself",
            Self::GnutlsAuthority => "GnuTLS trusting the authority itself",
        }
    }

    /// Whether it is OpenSSL's.
    const fn openssl(self) -> bool {
        matches!(
            self,
            Self::OpensslAnchor
                | Self::OpensslStore
                | Self::OpensslPartial
                | Self::OpensslAuthority
        )
    }

    /// The same library trusting the authority itself.
    const fn authority(self) -> Self {
        if self.openssl() {
            Self::OpensslAuthority
        } else {
            Self::GnutlsAuthority
        }
    }
}

/// Whether `GnuTLS`'s verifier takes the chain in `directory`'s file
/// `chain`, its leaf first, at [`NOW`], asked for `asked`, trusting the
/// certificates of the file `trusted` -- as every program of `GnuTLS`
/// reads the bundle, glib-networking's and wget's among them, each taking
/// the first trusted certificate on the way up as its anchor (`certtool
/// --verify`).
fn certtool_takes(directory: &Path, trusted: &str, chain: &str, asked: Asked<'_>) -> bool {
    let mut arguments: Vec<String> = [
        "--verify",
        "--load-ca-certificate",
        trusted,
        "--infile",
        chain,
    ]
    .map(str::to_owned)
    .to_vec();
    arguments.push(format!("--attime=@{NOW}"));
    match asked {
        Asked::Host(name) | Asked::Address(name) => {
            arguments.push(format!("--verify-hostname={name}"));
        }
        Asked::Mail(mailbox) => arguments.push(format!("--verify-email={mailbox}")),
        Asked::Nothing => {}
    }
    atomos_testkit::run::command("certtool")
        .args(&arguments)
        .current_dir(directory)
        .output()
        .expect("certtool runs")
        .status
        .success()
}

/// Whether OpenSSL's verifier (`openssl verify -x509_strict`) takes the
/// leaf in `directory`'s file `leaf` at [`NOW`], asked for `asked`, given
/// the certificates `given` names.
fn openssl_takes(directory: &Path, given: &[&str], leaf: &str, asked: Asked<'_>) -> bool {
    let mut arguments: Vec<String> = ["verify", "-x509_strict", "-attime"]
        .map(str::to_owned)
        .to_vec();
    arguments.push(NOW.to_string());
    arguments.extend(given.iter().map(|&word| word.to_owned()));
    let question = match asked {
        Asked::Host(name) => Some(("-verify_hostname", name)),
        Asked::Mail(mailbox) => Some(("-verify_email", mailbox)),
        Asked::Address(address) => Some(("-verify_ip", address)),
        Asked::Nothing => None,
    };
    if let Some((flag, value)) = question {
        arguments.extend([flag.to_owned(), value.to_owned()]);
    }
    arguments.push(leaf.to_owned());
    atomos_testkit::run::command("openssl")
        .args(&arguments)
        .current_dir(directory)
        .output()
        .expect("openssl runs")
        .status
        .success()
}

/// Runs the `openssl` command in `directory` with `arguments`, and holds it
/// to succeed.
fn openssl_in(directory: &Path, arguments: &[&str]) {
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
}

/// An organisation's authority made by the `openssl` command -- P-256, as
/// no profile makes one, its key at hand to issue what no profile issues
/// -- under `office.example.com`, with its own `nameConstraints` where
/// `own` gives them, and the pair that holds it there, kept in a directory
/// with the leaves issued into it: `root.pem`, `anchor.pem`, `cross.pem`,
/// and both as a store, `bundle.pem`.
struct Organisation {
    directory: tempfile::TempDir,
    cross: String,
}

impl Organisation {
    /// The authority, its pair and the directory.
    fn made(own: Option<&str>) -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        let constraints = own.map(|own| format!("nameConstraints=critical,{own}"));
        let mut arguments = vec![
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "root.pem",
            "-subj",
            "/O=Example/CN=Example Office Root",
            "-not_before",
            "20261201000000Z",
            "-not_after",
            "20271201000000Z",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ];
        if let Some(constraints) = &constraints {
            arguments.extend(["-addext", constraints]);
        }
        openssl_in(path, &arguments);
        let root = std::fs::read_to_string(path.join("root.pem")).expect("written");
        let authority = Authority::read(&root, NOW).expect("an authority");
        let pair = authority.constrained(&office(), NOW).expect("a pair");
        let anchor = pair.anchor().pem().expect("PEM");
        let cross = pair.cross().pem().expect("PEM");
        for (file, text) in [
            ("anchor.pem", anchor.clone()),
            ("cross.pem", cross.clone()),
            ("bundle.pem", format!("{anchor}{cross}")),
        ] {
            std::fs::write(path.join(file), text).expect("written");
        }
        Self { directory, cross }
    }

    /// `form`'s leaf, issued by the authority as `leaf.pem`, and the chain
    /// of it and the cross-certificate as `leaf-chain.pem`.
    fn issue(&self, leaf: &str, form: &Form) {
        let path = self.directory.path();
        let names = form
            .names
            .map_or_else(String::new, |names| format!("subjectAltName={names}\n"));
        let extensions = format!(
            "[e]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
             extendedKeyUsage=serverAuth,clientAuth,emailProtection\n\
             subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n{names}",
        );
        let (configuration, key, request) = (
            format!("{leaf}.cnf"),
            format!("{leaf}.key"),
            format!("{leaf}.csr"),
        );
        std::fs::write(path.join(&configuration), extensions).expect("written");
        openssl_in(
            path,
            &[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                &key,
                "-subj",
                form.subject,
                "-out",
                &request,
            ],
        );
        let issued = format!("{leaf}.pem");
        openssl_in(
            path,
            &[
                "x509",
                "-req",
                "-in",
                &request,
                "-CA",
                "root.pem",
                "-CAkey",
                "key.pem",
                "-not_before",
                "20261215000000Z",
                "-not_after",
                "20270115000000Z",
                "-extfile",
                &configuration,
                "-extensions",
                "e",
                "-out",
                &issued,
            ],
        );
        let pem = std::fs::read_to_string(path.join(&issued)).expect("written");
        std::fs::write(
            path.join(format!("{leaf}-chain.pem")),
            format!("{pem}{}", self.cross),
        )
        .expect("written");
    }

    /// Whether `verifier` takes the leaf `leaf`, asked for `asked`.
    fn takes(&self, leaf: &str, verifier: Verifier, asked: Asked<'_>) -> bool {
        let path = self.directory.path();
        let (single, chain) = (format!("{leaf}.pem"), format!("{leaf}-chain.pem"));
        match verifier {
            Verifier::OpensslAnchor => openssl_takes(
                path,
                &["-CAfile", "anchor.pem", "-untrusted", "cross.pem"],
                &single,
                asked,
            ),
            Verifier::OpensslStore => {
                openssl_takes(path, &["-CAfile", "bundle.pem"], &single, asked)
            }
            Verifier::OpensslPartial => openssl_takes(
                path,
                &["-partial_chain", "-CAfile", "cross.pem"],
                &single,
                asked,
            ),
            Verifier::OpensslAuthority => {
                openssl_takes(path, &["-CAfile", "root.pem"], &single, asked)
            }
            Verifier::GnutlsStore => certtool_takes(path, "bundle.pem", &single, asked),
            Verifier::GnutlsAnchor => certtool_takes(path, "anchor.pem", &chain, asked),
            Verifier::GnutlsAuthority => certtool_takes(path, "root.pem", &single, asked),
        }
    }
}

/// The question a rule of a table asks: `asked` where its level is the
/// second, "its name", else nothing.
fn question(level: usize, asked: Asked<'static>) -> Asked<'static> {
    if level == 1 { asked } else { Asked::Nothing }
}

/// Verifies: held by its pair, an organisation's authority of no name
/// constraints of its own counts for the project's domain alone in every
/// form of name OpenSSL or `GnuTLS` holds to a subtree, and in the forms
/// neither holds as the record of decision 0391 says -- every cell of the
/// table of [`FORMS`], asked for nothing and for its name, by every way a
/// verifier is given the pair; the breaker, the authority itself trusted,
/// takes every form. Technique: decision table (CONTRIBUTING §7a rule 6),
/// its rules every form, every question and every verifier. Oracle: RFC
/// 5280, 4.2.1.10, RFC 8398, 6, and the libraries' documented rules, as
/// each [`Form`] writes them; OpenSSL's and `GnuTLS`'s own verifiers the
/// code under test.
#[test]
fn the_pair_holds_every_form_of_name_a_constraint_holds_and_the_table_says_the_rest() {
    let organisation = Organisation::made(None);
    for (index, form) in FORMS.iter().enumerate() {
        organisation.issue(&format!("leaf{index}"), form);
    }
    let forms: Vec<&str> = FORMS.iter().map(|form| form.name).collect();
    let verifiers: Vec<&str> = Verifier::ALL.iter().map(|way| way.said()).collect();
    let conditions = [
        Condition {
            name: "the form",
            levels: &forms,
        },
        Condition {
            name: "what is asked",
            levels: &["nothing", "its name, where a verifier is asked one"],
        },
        Condition {
            name: "the verifier",
            levels: &verifiers,
        },
    ];
    let judged = judge(
        &conditions,
        |rule| {
            let asked = question(rule[1], FORMS[rule[0]].asked);
            organisation.takes(&format!("leaf{}", rule[0]), Verifier::ALL[rule[2]], asked)
        },
        |rule| {
            let (form, way) = (&FORMS[rule[0]], Verifier::ALL[rule[2]]);
            match way {
                Verifier::OpensslAuthority | Verifier::GnutlsAuthority => true,
                _ if way.openssl() => form.openssl,
                _ => form.gnutls,
            }
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(judged.rules(), FORMS.len() * 2 * Verifier::ALL.len());
}

/// The leaves of the table of an authority whose own constraints narrow
/// the domain: each within the domain, inside its own subtrees or beside
/// them, in the forms they name.
const NARROWED: [Form; 8] = [
    Form {
        name: "a DNS name below the domain",
        subject: "/CN=wiki.office.example.com",
        names: Some("DNS:wiki.office.example.com"),
        asked: Asked::Host("wiki.office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "the domain's own DNS name",
        subject: "/CN=office.example.com",
        names: Some("DNS:office.example.com"),
        asked: Asked::Host("office.example.com"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a URI of its own host",
        subject: "/O=Example",
        names: Some("URI:https://api.office.example.com/"),
        asked: Asked::Nothing,
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a URI of another host below the domain",
        subject: "/O=Example",
        names: Some("URI:https://wiki.office.example.com/"),
        asked: Asked::Nothing,
        openssl: false,
        gnutls: true,
    },
    Form {
        name: "a URI of the domain's host",
        subject: "/O=Example",
        names: Some("URI:https://office.example.com/"),
        asked: Asked::Nothing,
        openssl: false,
        gnutls: true,
    },
    Form {
        name: "a mailbox at a host below the domain",
        subject: "/O=Example",
        names: Some("email:ada@mail.office.example.com"),
        asked: Asked::Mail("ada@mail.office.example.com"),
        openssl: true,
        gnutls: true,
    },
    Form {
        name: "a mailbox at the domain's host",
        subject: "/O=Example",
        names: Some("email:ada@office.example.com"),
        asked: Asked::Mail("ada@office.example.com"),
        openssl: false,
        gnutls: false,
    },
    Form {
        name: "a mailbox of its own exactly",
        subject: "/O=Example",
        names: Some("email:grace@hr.office.example.com"),
        asked: Asked::Mail("grace@hr.office.example.com"),
        openssl: true,
        gnutls: true,
    },
];

/// Verifies: an authority's own name constraints narrower than the domain
/// -- the names below it alone, a DNS subtree written with a leading dot as
/// x509-limbo's `rfc5280::nc::invalid-dnsname-leading-period` has it; a
/// URI of one host; mailboxes below it and one mailbox beside -- hold
/// through the pair exactly as they hold with the authority itself
/// trusted, by each library, each form: what `ProjectDomain::held` writes
/// is what the authority's own constraints take within the domain, and no
/// more. The verdicts on the rules where its own refuse are asked apart,
/// so that the table compares something. Technique: decision table, its
/// rules every leaf, every question and every way of the pair.
/// Oracle: differential -- the same library trusting the authority itself,
/// which reads its own constraints.
#[test]
fn an_authority_s_own_constraints_hold_through_the_pair_as_through_itself() {
    let organisation = Organisation::made(Some(
        "permitted;DNS:.office.example.com,permitted;URI:api.office.example.com,\
         permitted;email:.office.example.com,permitted;email:grace@hr.office.example.com",
    ));
    for (index, form) in NARROWED.iter().enumerate() {
        organisation.issue(&format!("narrow{index}"), form);
    }
    let leaves: Vec<&str> = NARROWED.iter().map(|form| form.name).collect();
    let verifiers: Vec<&str> = Verifier::PAIR.iter().map(|way| way.said()).collect();
    let conditions = [
        Condition {
            name: "the leaf",
            levels: &leaves,
        },
        Condition {
            name: "what is asked",
            levels: &["nothing", "its name, where a verifier is asked one"],
        },
        Condition {
            name: "the verifier",
            levels: &verifiers,
        },
    ];
    let takes = |rule: &[usize], way: Verifier| {
        let asked = question(rule[1], NARROWED[rule[0]].asked);
        organisation.takes(&format!("narrow{}", rule[0]), way, asked)
    };
    judge(
        &conditions,
        |rule| takes(rule, Verifier::PAIR[rule[2]]),
        |rule| takes(rule, Verifier::PAIR[rule[2]].authority()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // What each library's reading of the authority's own constraints is,
    // as the rows write it: the oracle refuses where they say.
    for (index, form) in NARROWED.iter().enumerate() {
        let leaf = format!("narrow{index}");
        for way in [Verifier::OpensslAuthority, Verifier::GnutlsAuthority] {
            let expected = if way.openssl() {
                form.openssl
            } else {
                form.gnutls
            };
            assert_eq!(
                organisation.takes(&leaf, way, Asked::Nothing),
                expected,
                "{}: {}",
                form.name,
                way.said()
            );
        }
    }
}

/// Labels of a host's name: a letter, then letters and digits.
fn dns_label() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9]{0,6}"
}

proptest! {
    // Twenty-four cases: each makes a root, a pair and a server's
    // certificate, P-384 keys, and verifies by OpenSSL (§5d rule 34).
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Property: a server's certificate of the authority's verifies
    /// through the pair exactly where the project domain's own matcher
    /// permits its name. Oracle: `ProjectDomain::permits` (Kani-proved
    /// against RFC 5280's `dNSName` subtree) and OpenSSL's verifier agree.
    #[test]
    fn the_pair_admits_a_name_exactly_where_the_domain_permits_it(
        labels in prop::collection::vec(dns_label(), 1..3),
        under in any::<bool>(),
    ) {
        let organisation = organisation_root();
        let authority = Authority::read(&organisation.0.pem().expect("PEM"), NOW)
            .expect("an authority");
        let pair = authority.constrained(&office(), NOW).expect("a pair");
        let name = if under {
            format!("{}.office.example.com", labels.join("."))
        } else {
            format!("{}.example.org", labels.join("."))
        };
        let leaf = server(&organisation, &name);
        prop_assert_eq!(
            verifies(&leaf, &[pair.cross().clone()], &[pair.anchor().clone()], &name),
            office().permits(&name)
        );
    }
}
