// SPDX-License-Identifier: Apache-2.0

//! An organisation's authority (D-20261223-0652-4, D-20261224-1413-11):
//! every refusal of its reader, a partition of what a project may give;
//! and the anchor and cross-certificate that hold it to the project's
//! domain, judged by OpenSSL's verifier -- the oracle every program that
//! reads the machine's bundle is: a server's certificate the authority
//! issued for a name under the domain verifies, one for a name outside it
//! does not, and without the pair -- the breaker, the constraint taken away
//! -- both do.

use atomos_cryptography::certificate::{self, Certificate, ExtendedKeyUsage, Issuer, Verification};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::organisation::{Authority, Constrained, Refused, STRENGTH, Unkept};
use atomos_pki::profile::{self, BACKDATING, DAY, Profile};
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
/// [`NOW`], trusting the certificates of `trusted` -- the bundle as every
/// program of `GnuTLS` reads it, glib-networking's and wget's among them,
/// each taking the first trusted certificate on the way up as its anchor
/// (`certtool --verify`).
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
    atomos_testkit::run::command("certtool")
        .args([
            "--verify",
            "--load-ca-certificate",
            "trusted.pem",
            "--infile",
            "chain.pem",
            &format!("--verify-hostname={name}"),
            &format!("--attime=@{NOW}"),
        ])
        .current_dir(directory.path())
        .output()
        .expect("certtool runs")
        .status
        .success()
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
                domain: &office(),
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
                domain: &office(),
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
            domain: &office(),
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
