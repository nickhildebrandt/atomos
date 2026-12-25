// SPDX-License-Identifier: Apache-2.0

//! The anchors as an image ships them: read back as written, refused by
//! the line where amiss, and a certificate's issuer judged by the status
//! its service had at an instant.

mod common;

use std::sync::LazyLock;

use atomos_cryptography::certificate::Certificate;
use atomos_trusted_list::anchors::{
    Anchors, Assert, Criteria, Criterion, EIDAS, Identity, Issue, Judgment, KeyUsageBit, Kind,
    MOST, Period, Provider, Qualification, Qualifier, Service, Status, Territory, Unreadable,
    Usage,
};
use atomos_trusted_list::instant::Instant;
use atomos_trusted_list::list;
use proptest::prelude::*;

use common::{fixture, lotl};

/// The certificates the LOTL names as the territories' signers, each one
/// atomos reads: real certificates of every territory, some naming no
/// country.
static CERTIFICATES: LazyLock<Vec<Identity>> = LazyLock::new(|| {
    lotl()
        .pointers
        .into_iter()
        .flat_map(|pointer| pointer.signers)
        .map(|der| Identity::new(der).expect("every signer the LOTL names, read"))
        .collect()
});

/// A certificate of the LOTL's whose subject names `country`.
fn of_country(country: &str) -> Identity {
    CERTIFICATES
        .iter()
        .find(|identity| {
            Certificate::read_der(identity.der())
                .expect("read")
                .country()
                .as_deref()
                == Some(country)
        })
        .cloned()
        .unwrap_or_else(|| panic!("a certificate of {country}"))
}

/// A certificate whose subject names no country: `tests/fixtures/
/// certificates/no-country.der`, made once by `openssl req -x509 -newkey
/// ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=An issuer naming
/// no country" -days 36500 -outform DER`, its key thrown away.
fn of_no_country() -> Certificate {
    let der = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/certificates/no-country.der"
    ))
    .expect("the fixture");
    Certificate::read_der(&der).expect("read")
}

fn verified(name: &str, lotl: &list::List) -> list::List {
    let bytes = fixture(name);
    list::read(&bytes)
        .and_then(|read| read.verified(lotl))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
}

fn at(text: &str) -> Instant {
    Instant::parsed(text).expect("an instant")
}

/// The anchors of the real lists, the organisation's authority one of
/// Iceland's certificates.
fn real() -> (Anchors, Identity) {
    let lotl = lotl();
    let lists = ["li", "is", "el"]
        .map(|name| verified(name, &lotl))
        .to_vec();
    let organisation = lists[1].territory.providers[0].services[0].identities[0].clone();
    let anchors =
        list::anchors(&lotl, lists, vec![organisation.der().to_vec()]).expect("assembled");
    (anchors, organisation)
}

/// Verifies: REQ-SIGN-156, REQ-SIGN-158. Technique: example-based testing
/// on the real lists. Oracle: the anchors assembled -- the file written
/// and read back is the same anchors, the territories in the order of
/// their codes, and every other territory the LOTL points at in XML named
/// as missing.
#[test]
fn the_real_lists_anchors_read_back_as_written() {
    let (anchors, organisation) = real();
    let codes: Vec<&str> = anchors
        .territories
        .iter()
        .map(|territory| territory.code.as_str())
        .collect();
    assert_eq!(codes, ["EL", "IS", "LI"]);
    assert_eq!(anchors.lotl.sequence, 400);
    assert_eq!(anchors.organisation, [organisation]);
    let mut pointed: Vec<String> = lotl()
        .pointers
        .iter()
        .filter(|pointer| {
            pointer.xml && !["EU", "EL", "IS", "LI"].contains(&pointer.territory.as_str())
        })
        .map(|pointer| pointer.territory.clone())
        .collect();
    pointed.sort();
    pointed.dedup();
    assert_eq!(anchors.missing, pointed);
    assert!(anchors.missing.contains(&"CY".to_owned()));
    let qualified = anchors
        .territories
        .iter()
        .flat_map(|territory| &territory.providers)
        .flat_map(|provider| &provider.services)
        .flat_map(|service| &service.periods)
        .any(|period| !period.qualifications.is_empty());
    assert!(qualified, "the real lists qualify their services");
    let written = anchors.written();
    assert!(
        written.starts_with(
            "atomos-trust-anchors\nlotl 400 2026-12-22T10:54:35Z 2027-06-21T09:54:35Z\n"
        )
    );
    assert!(written.contains("\nmissing CY\n"));
    assert_eq!(Anchors::read(&written), Ok(anchors));
}

/// Verifies: REQ-SIGN-154. Technique: example-based testing of the
/// assembly. Oracle: the LOTL's pointers -- a territory's list given twice,
/// or signed by a signer the LOTL does not name for it, is refused.
#[test]
fn a_list_given_twice_or_vouched_for_elsewhere_is_not_assembled() {
    let lotl = lotl();
    let iceland = verified("is", &lotl);
    let error = list::anchors(&lotl, vec![iceland.clone(), iceland.clone()], Vec::new())
        .expect_err("twice");
    assert!(matches!(&error, list::Error::Unpointed(code) if code == "IS"));
    let mut forged = iceland.clone();
    forged.territory.code = "LI".to_owned();
    let error = list::anchors(&lotl, vec![forged], Vec::new()).expect_err("elsewhere");
    assert!(matches!(&error, list::Error::Unpointed(code) if code == "LI"));
}

/// Verifies: REQ-SIGN-156. Technique: fault injection of what a list may
/// hold and the anchors' file cannot -- a name of a control character --
/// and of an organisation's authority that is no certificate. Oracle: the
/// reader of the file -- the build gives no anchors the image's reader
/// would refuse.
#[test]
fn anchors_their_reader_would_refuse_are_not_assembled() {
    let lotl = lotl();
    let iceland = verified("is", &lotl);
    let mut named = iceland.clone();
    named.territory.providers[0].name = "a\u{85}b".to_owned();
    let error = list::anchors(&lotl, vec![named], Vec::new()).expect_err("a control");
    assert!(
        matches!(&error, list::Error::Unwritable(Unreadable::Line { .. })),
        "{}",
        atomos_error::said(&error)
    );
    let error = list::anchors(&lotl, vec![iceland], vec![b"no certificate".to_vec()])
        .expect_err("no certificate");
    assert!(
        matches!(&error, list::Error::Organisation(_)),
        "{}",
        atomos_error::said(&error)
    );
}

/// A period from `since` of `status` and `kind`, for signatures.
fn period(since: &str, status: Status, kind: Kind) -> Period {
    Period {
        since: at(since),
        status,
        kind: Some(kind),
        usages: vec![Usage::Signatures],
        qualifications: Vec::new(),
    }
}

/// Anchors of one territory, `XX`, of one provider of `services`, and the
/// territories `missing`.
fn of_services(services: Vec<Service>, missing: &[&str]) -> Anchors {
    let issue = Issue {
        sequence: 1,
        issued: at("2026-01-01T00:00:00Z"),
        next_update: Some(at("2026-07-01T00:00:00Z")),
    };
    Anchors {
        lotl: issue,
        territories: vec![Territory {
            code: "XX".to_owned(),
            issue,
            providers: vec![Provider {
                name: "A provider".to_owned(),
                services,
            }],
        }],
        missing: missing.iter().map(|code| (*code).to_owned()).collect(),
        organisation: Vec::new(),
    }
}

/// Anchors of one service of `identity`, granted for qualified
/// certificates from 2016-07-01, withdrawn from 2020-01-01 and granted
/// again from 2021-01-01, a time-stamp service of the same key granted
/// from 2010.
fn judged(identity: &Identity) -> Anchors {
    of_services(
        vec![
            Service {
                name: "Stamps".to_owned(),
                identities: vec![identity.clone()],
                periods: vec![period(
                    "2010-01-01T00:00:00Z",
                    Status::Granted,
                    Kind::QualifiedTimeStamps,
                )],
            },
            Service {
                name: "Certificates".to_owned(),
                identities: vec![identity.clone()],
                periods: vec![
                    period(
                        "2016-07-01T00:00:00Z",
                        Status::Granted,
                        Kind::QualifiedCertificates,
                    ),
                    period(
                        "2020-01-01T00:00:00Z",
                        Status::Withdrawn,
                        Kind::QualifiedCertificates,
                    ),
                    period(
                        "2021-01-01T00:00:00Z",
                        Status::Granted,
                        Kind::QualifiedCertificates,
                    ),
                ],
            },
        ],
        &[],
    )
}

/// The service and the instant of its period `judgment` grants, `None`
/// where it is not granted; any other judgment is a failure.
fn grant(judgment: Judgment<'_>) -> Option<(String, String)> {
    match judgment {
        Judgment::Granted(grant) => {
            Some((grant.service.name.clone(), grant.period.since.to_string()))
        }
        Judgment::NotGranted => None,
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-SIGN-155. Technique: equivalence partitioning and
/// boundary-value analysis of the status history: before the first
/// period, at each period's instant, the second before it and the second
/// after it; a period granted, withdrawn and granted again; a service of
/// another kind and a certificate of another key. Oracle: the requirement
/// -- qualified only by a service whose status was granted, of the kind
/// asked for, at the instant asked about, a period holding from its
/// instant, inclusive, to the next one's, exclusive.
#[test]
fn a_certificate_is_qualified_only_by_a_service_granted_at_the_signing_time() {
    let identity = of_country("IS");
    let anchors = judged(&identity);
    let issuer = Certificate::read_der(identity.der()).expect("a certificate");
    let qualified = |instant: &str| {
        grant(
            anchors
                .judged(&issuer, Kind::QualifiedCertificates, at(instant))
                .expect("judged"),
        )
    };
    let granted = |since: &str| Some(("Certificates".to_owned(), since.to_owned()));
    assert_eq!(qualified("1999-01-01T00:00:00Z"), None);
    assert_eq!(qualified("2016-06-30T23:59:59Z"), None);
    assert_eq!(
        qualified("2016-07-01T00:00:00Z"),
        granted("2016-07-01T00:00:00Z")
    );
    assert_eq!(
        qualified("2016-07-01T00:00:01Z"),
        granted("2016-07-01T00:00:00Z")
    );
    assert_eq!(
        qualified("2019-12-31T23:59:59Z"),
        granted("2016-07-01T00:00:00Z")
    );
    assert_eq!(qualified("2020-01-01T00:00:00Z"), None);
    assert_eq!(qualified("2020-06-01T00:00:00Z"), None);
    assert_eq!(qualified("2020-12-31T23:59:59Z"), None);
    assert_eq!(
        qualified("2021-01-01T00:00:00Z"),
        granted("2021-01-01T00:00:00Z")
    );
    assert_eq!(
        qualified("2099-01-01T00:00:00Z"),
        granted("2021-01-01T00:00:00Z")
    );
    // The time-stamp service is granted for its own kind, not for
    // certificates, and the certificates' for theirs alone.
    let stamped = grant(
        anchors
            .judged(
                &issuer,
                Kind::QualifiedTimeStamps,
                at("2012-01-01T00:00:00Z"),
            )
            .expect("judged"),
    );
    assert_eq!(stamped.map(|(name, _)| name).as_deref(), Some("Stamps"));
    assert_eq!(qualified("2012-01-01T00:00:00Z"), None);
    let stranger = Certificate::read_der(of_country("LI").der()).expect("a certificate");
    let elsewhere = anchors
        .judged(
            &stranger,
            Kind::QualifiedCertificates,
            at("2022-01-01T00:00:00Z"),
        )
        .expect("judged");
    assert_eq!(elsewhere, Judgment::NotGranted);
    // Each period is found at its own instant, and nothing before the
    // first.
    let service = &anchors.territories[0].providers[0].services[1];
    assert_eq!(service.at(at("2016-06-30T23:59:59Z")), None);
    assert_eq!(
        service
            .at(at("2020-01-01T00:00:00Z"))
            .map(|period| period.status),
        Some(Status::Withdrawn)
    );
}

/// Verifies: REQ-SIGN-155. Technique: exhaustive equivalence partitioning
/// of every status, at the last second before eIDAS applied and at its
/// first; and an example of a service accredited before it and granted
/// from it. Oracle: ETSI TS 119 615's mapping -- before 1 July 2016 under
/// supervision, in cessation of it, accredited and set by national law
/// count as granted, every other status as not; from then on granted
/// alone.
#[test]
fn a_status_before_eidas_counts_as_ts_119_615_maps_it() {
    let before = Instant(EIDAS.0 - 1);
    let then = [
        Status::Granted,
        Status::UnderSupervision,
        Status::SupervisionInCessation,
        Status::Accredited,
        Status::SetByNationalLaw,
    ];
    for status in Status::ALL {
        assert_eq!(
            status.granted_at(before),
            then.contains(status),
            "{status:?}"
        );
        assert_eq!(
            status.granted_at(EIDAS),
            *status == Status::Granted,
            "{status:?}"
        );
    }
    let identity = of_country("IS");
    let issuer = Certificate::read_der(identity.der()).expect("a certificate");
    let anchors = of_services(
        vec![
            Service {
                name: "Accredited".to_owned(),
                identities: vec![identity.clone()],
                periods: vec![
                    period(
                        "2010-01-01T00:00:00Z",
                        Status::Accredited,
                        Kind::QualifiedCertificates,
                    ),
                    period(
                        "2016-07-01T00:00:00Z",
                        Status::Granted,
                        Kind::QualifiedCertificates,
                    ),
                ],
            },
            Service {
                name: "Left as it was".to_owned(),
                identities: vec![identity],
                periods: vec![period(
                    "2011-01-01T00:00:00Z",
                    Status::UnderSupervision,
                    Kind::QualifiedTimeStamps,
                )],
            },
        ],
        &[],
    );
    let judged =
        |kind, instant: &str| grant(anchors.judged(&issuer, kind, at(instant)).expect("judged"));
    assert_eq!(
        judged(Kind::QualifiedCertificates, "2016-06-30T23:59:59Z"),
        Some(("Accredited".to_owned(), "2010-01-01T00:00:00Z".to_owned()))
    );
    assert_eq!(
        judged(Kind::QualifiedCertificates, "2016-07-01T00:00:00Z"),
        Some(("Accredited".to_owned(), "2016-07-01T00:00:00Z".to_owned()))
    );
    assert_eq!(
        judged(Kind::QualifiedTimeStamps, "2016-06-30T23:59:59Z"),
        Some((
            "Left as it was".to_owned(),
            "2011-01-01T00:00:00Z".to_owned()
        ))
    );
    assert_eq!(
        judged(Kind::QualifiedTimeStamps, "2016-07-01T00:00:00Z"),
        None
    );
}

/// Verifies: REQ-SIGN-155. Technique: equivalence partitioning of a grant
/// -- with no qualification, with one. Oracle: the coordinator's ruling of
/// 2026-12-23 -- a service the list qualifies is not said to make a
/// certificate qualified until its criteria are judged.
#[test]
fn a_grant_with_qualifications_is_not_said_qualified() {
    let identity = of_country("IS");
    let issuer = Certificate::read_der(identity.der()).expect("a certificate");
    let mut qualified = period(
        "2016-07-01T00:00:00Z",
        Status::Granted,
        Kind::QualifiedCertificates,
    );
    qualified.qualifications = vec![Qualification {
        qualifiers: vec![Qualifier::NotQualified],
        criteria: Criteria {
            assert: Assert::All,
            criteria: vec![Criterion::Policies(vec!["1.2.3".to_owned()])],
        },
    }];
    let anchors = of_services(
        vec![Service {
            name: "Qualified".to_owned(),
            identities: vec![identity],
            periods: vec![qualified],
        }],
        &[],
    );
    let judgment = anchors
        .judged(
            &issuer,
            Kind::QualifiedCertificates,
            at("2020-01-01T00:00:00Z"),
        )
        .expect("judged");
    assert!(
        matches!(&judgment, Judgment::Conditional(grant) if grant.service.name == "Qualified"),
        "{judgment:?}"
    );
}

/// Verifies: REQ-SIGN-156. Technique: example-based testing of one
/// qualification holding every kind of criterion, a criteria list within
/// it. Oracle: the file's lines as decision 0321 writes them, one a
/// criterion, and the file read back as the same anchors.
#[test]
fn a_qualification_of_every_criterion_is_written_a_line_each_and_read_back() {
    let mut qualified = period(
        "2016-07-01T00:00:00Z",
        Status::Granted,
        Kind::QualifiedCertificates,
    );
    let text = |identifiers: &[&str]| -> Vec<String> {
        identifiers
            .iter()
            .map(|identifier| (*identifier).to_owned())
            .collect()
    };
    qualified.qualifications = vec![Qualification {
        qualifiers: vec![Qualifier::Statement, Qualifier::ForSignatures],
        criteria: Criteria {
            assert: Assert::AtLeastOne,
            criteria: vec![
                Criterion::KeyUsage(vec![
                    (KeyUsageBit::NonRepudiation, true),
                    (KeyUsageBit::DigitalSignature, false),
                ]),
                Criterion::Policies(text(&["1.2.3", "1.2.4"])),
                Criterion::ExtendedKeyUsages(text(&["1.3.6.1.5.5.7.3.4"])),
                Criterion::SubjectAttributes(text(&["2.5.4.97"])),
                Criterion::Criteria(Criteria {
                    assert: Assert::None,
                    criteria: vec![Criterion::Policies(text(&["1.2.5"]))],
                }),
            ],
        },
    }];
    let anchors = of_services(
        vec![Service {
            name: "Qualified".to_owned(),
            identities: vec![of_country("IS")],
            periods: vec![qualified],
        }],
        &[],
    );
    let written = anchors.written();
    assert!(
        written.contains(
            "qualification QCStatement QCForESig\n\
             criteria atLeastOne\n\
             keyusage nonRepudiation=true digitalSignature=false\n\
             policies 1.2.3 1.2.4\n\
             extendedkeyusages 1.3.6.1.5.5.7.3.4\n\
             subjectattributes 2.5.4.97\n\
             criteria none\n\
             policies 1.2.5\n\
             end\n\
             end\n"
        ),
        "{written}"
    );
    assert_eq!(Anchors::read(&written), Ok(anchors));
}

/// Verifies: REQ-SIGN-158. Technique: equivalence partitioning of the
/// issuer's territory -- missing, among the anchors, unnamed with a list
/// missing and unnamed with none -- and the EU's spelling of Greece.
/// Oracle: the coordinator's ruling of 2026-12-23 -- a certificate from a
/// territory whose list is missing is unknown, never not qualified.
#[test]
fn an_issuer_of_a_missing_territory_is_unknown_never_not_granted() {
    let greek = Certificate::read_der(of_country("GR").der()).expect("read");
    let icelandic = Certificate::read_der(of_country("IS").der()).expect("read");
    let unnamed = of_no_country();
    let anchors = of_services(Vec::new(), &["EL"]);
    let judged = |issuer: &Certificate| {
        anchors
            .judged(
                issuer,
                Kind::QualifiedCertificates,
                at("2020-01-01T00:00:00Z"),
            )
            .expect("judged")
    };
    assert_eq!(judged(&greek), Judgment::Unknown(Some("EL".to_owned())));
    assert_eq!(judged(&icelandic), Judgment::NotGranted);
    assert_eq!(judged(&unnamed), Judgment::Unknown(None));
    let whole = of_services(Vec::new(), &[]);
    assert_eq!(
        whole
            .judged(
                &unnamed,
                Kind::QualifiedCertificates,
                at("2020-01-01T00:00:00Z")
            )
            .expect("judged"),
        Judgment::NotGranted
    );
}

/// The lines of a file up to a period of a service, line 6.
const PERIOD: &str = "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nperiod 2020-01-01T00:00:00Z granted CA/QC\n";

/// The files amiss, each with the line and the words its refusal says.
const AMISS: &[(&str, usize, &str)] = &[
    ("", 1, "header"),
    (
        "atomos-trust-anchors\n",
        2,
        "is not the list of lists' issue",
    ),
    ("atomos-trust-anchors\nlotl x\n", 2, "no issue"),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z - more\n",
        2,
        "no issue",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z\n",
        2,
        "no issue",
    ),
    ("atomos-trust-anchors\nlotl 1 yesterday -\n", 2, "no issue"),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z soon\n",
        2,
        "no issue",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory\n",
        3,
        "has no value",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX\n",
        3,
        "is no territory",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory xx 1 2026-01-01T00:00:00Z -\n",
        3,
        "two capital letters",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1\n",
        3,
        "no issue of a territory",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\n",
        4,
        "named before",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nmissing XX\n",
        4,
        "named before",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nmissing CY\nterritory CY 1 2026-01-01T00:00:00Z -\n",
        4,
        "named before",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nmissing Cyprus\n",
        3,
        "two capital letters",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nprovider P\n",
        3,
        "outside a territory",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nservice S\n",
        3,
        "outside a provider",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nidentity AQID\n",
        3,
        "outside a service",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider  P\n",
        4,
        "a space at an end",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\u{7}\n",
        4,
        "control",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nidentity !\n",
        6,
        "no base64",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nidentity AQJ=\n",
        6,
        "no base64",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nidentity AQI\n",
        6,
        "no base64",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nidentity \n",
        6,
        "no certificate atomos reads",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nidentity AQID\n",
        6,
        "no certificate atomos reads",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\norganisation AQID\n",
        3,
        "no certificate atomos reads",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nperiod never granted CA/QC\n",
        6,
        "from no instant",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nperiod 2020-01-01T00:00:00Z lost CA/QC\n",
        6,
        "no status",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nperiod 2020-01-01T00:00:00Z granted\n",
        6,
        "no kind",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nperiod 2020-01-01T00:00:00Z granted CA/XX\n",
        6,
        "no kind",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nperiod 2020-01-01T00:00:00Z granted other ForAll\n",
        6,
        "usage",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nperiod 2020-01-01T00:00:00Z granted other\nperiod 2020-01-01T00:00:00Z withdrawn other\n",
        7,
        "not after the one before",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nterritory XX 1 2026-01-01T00:00:00Z -\nprovider P\nservice S\nqualification QCStatement\n",
        6,
        "outside a period",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\ncriteria all\n",
        3,
        "outside a qualification's criteria",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\npolicies 1.2.3\n",
        3,
        "outside a qualification's criteria",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\nend\n",
        3,
        "ends no criteria",
    ),
    (
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\ntrust me\n",
        3,
        "no word",
    ),
];

/// The files amiss after a period, line 6: each the lines after it, with
/// the line and the words its refusal says.
const AMISS_AFTER_A_PERIOD: &[(&str, usize, &str)] = &[
    (
        "qualification QCSometimes\n",
        7,
        "qualifier the anchors do not know",
    ),
    (
        "qualification QCStatement \n",
        7,
        "qualifier the anchors do not know",
    ),
    (
        "qualification QCStatement\ncriteria some\n",
        8,
        "no assertion",
    ),
    ("qualification QCStatement\nprovider Q\n", 8, "not ended"),
    (
        "qualification QCStatement\nqualification QCStatement\n",
        8,
        "not ended",
    ),
    ("qualification QCStatement\nend\n", 8, "ends no criteria"),
    ("qualification QCStatement\n", 8, "not ended"),
    ("qualification QCStatement\ncriteria all\n", 9, "not ended"),
    (
        "qualification QCStatement\ncriteria all\nend\nend\n",
        10,
        "ends no criteria",
    ),
    (
        "qualification QCStatement\ncriteria all\nend\ncriteria all\n",
        10,
        "outside a qualification's criteria",
    ),
    (
        "qualification QCStatement\ncriteria all\nkeyusage nonRepudiation\n",
        9,
        "key usage",
    ),
    (
        "qualification QCStatement\ncriteria all\nkeyusage nonRepudiation=yes\n",
        9,
        "key usage",
    ),
    (
        "qualification QCStatement\ncriteria all\nkeyusage everything=true\n",
        9,
        "key usage",
    ),
    (
        "qualification QCStatement\ncriteria all\npolicies 1.2.3 \n",
        9,
        "identifier",
    ),
    (
        "qualification QCStatement\ncriteria all\nsubjectattributes 2.5.4.\u{1}\n",
        9,
        "identifier",
    ),
    (
        "qualification QCStatement\ncriteria all\nperiod 2021-01-01T00:00:00Z granted CA/QC\n",
        9,
        "not ended",
    ),
];

/// Verifies: REQ-SIGN-156. Technique: example-based testing, one file per
/// way a line can be amiss. Oracle: the format -- each refused naming its
/// line and what is amiss.
#[test]
fn a_file_amiss_is_refused_by_the_line_and_what_is_amiss() {
    let after_a_period = AMISS_AFTER_A_PERIOD
        .iter()
        .map(|&(lines, line, problem)| (format!("{PERIOD}{lines}"), line, problem));
    let amiss = AMISS
        .iter()
        .map(|&(file, line, problem)| (file.to_owned(), line, problem))
        .chain(after_a_period);
    for (file, line, problem) in amiss {
        let refused = Anchors::read(&file).expect_err("refused");
        assert!(
            matches!(refused, Unreadable::Line { line: found, .. } if found == line),
            "{file}: {}",
            atomos_error::said(&refused)
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains(problem), "{file}: {said}");
    }
    // Nothing but organisations after the first.
    let certificate = atomos_cryptography::base64::encode(of_country("IS").der());
    let after = format!(
        "atomos-trust-anchors\nlotl 1 2026-01-01T00:00:00Z -\norganisation {certificate}\nmissing XX\n"
    );
    let refused = Anchors::read(&after).expect_err("refused");
    assert!(
        atomos_error::said(&refused)
            .contains("line 4 of the anchors stands after the organisation"),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(Anchors::read(&" ".repeat(MOST + 1)), Err(Unreadable::Large));
    assert!(atomos_error::said(&Unreadable::Large).contains("larger than"));
}

/// Verifies: REQ-SIGN-156. Technique: exhaustive testing of every word.
/// Oracle: TS 119 612's URIs and words -- each status, kind, usage,
/// qualifier, key usage bit and assertion is read back from its word and
/// its URI as itself, and a URI of a kind not kept or a word without its
/// prefix as none.
#[test]
fn every_word_and_uri_names_its_own() {
    for status in Status::ALL {
        assert_eq!(Status::of_word(status.word()), Some(*status));
        assert_eq!(
            Status::of_uri(&format!("{}{}", Status::PREFIX, status.word())),
            Some(*status)
        );
    }
    for kind in Kind::ALL {
        assert_eq!(
            Kind::of_uri(&format!("{}{}", Kind::PREFIX, kind.word())),
            Some(*kind)
        );
    }
    for usage in Usage::ALL {
        assert_eq!(
            Usage::of_uri(&format!("{}{}", Usage::PREFIX, usage.word())),
            Some(*usage)
        );
    }
    for qualifier in Qualifier::ALL {
        assert_eq!(
            Qualifier::of_uri(&format!("{}{}", Qualifier::PREFIX, qualifier.word())),
            Some(*qualifier)
        );
    }
    for bit in KeyUsageBit::ALL {
        assert_eq!(KeyUsageBit::of_word(bit.word()), Some(*bit));
    }
    for assert in Assert::ALL {
        assert_eq!(Assert::of_word(assert.word()), Some(*assert));
    }
    assert_eq!(
        Kind::of_uri("http://uri.etsi.org/TrstSvc/Svctype/CA/PKC"),
        None
    );
    assert_eq!(Status::of_uri("granted"), None);
    assert_eq!(Qualifier::of_uri("QCStatement"), None);
}

/// An instant of the years the lists write.
fn instant() -> impl Strategy<Value = Instant> {
    (0_i64..4_102_444_800).prop_map(Instant)
}

/// A name: words of letters, digits and marks, single spaces between.
fn name() -> impl Strategy<Value = String> {
    proptest::collection::vec("[\\p{L}\\p{N}*.,()&'-]{1,8}", 1..4).prop_map(|words| words.join(" "))
}

fn issue() -> impl Strategy<Value = Issue> {
    (any::<u64>(), instant(), proptest::option::of(instant())).prop_map(
        |(sequence, issued, next_update)| Issue {
            sequence,
            issued,
            next_update,
        },
    )
}

/// A certificate of the LOTL's.
fn identity() -> impl Strategy<Value = Identity> {
    proptest::sample::select(CERTIFICATES.clone())
}

/// Criteria two deep, of every kind of criterion.
fn criteria() -> impl Strategy<Value = Criteria> {
    let identifiers = proptest::collection::vec("[0-9a-z.:/]{1,12}", 1..3);
    let leaf = prop_oneof![
        proptest::collection::vec(
            (
                proptest::sample::select(KeyUsageBit::ALL.to_vec()),
                any::<bool>()
            ),
            1..3
        )
        .prop_map(Criterion::KeyUsage),
        identifiers.clone().prop_map(Criterion::Policies),
        identifiers.clone().prop_map(Criterion::ExtendedKeyUsages),
        identifiers.prop_map(Criterion::SubjectAttributes),
    ]
    .boxed();
    let assert = proptest::sample::select(Assert::ALL.to_vec());
    let inner = (
        assert.clone(),
        proptest::collection::vec(leaf.clone(), 0..3),
    )
        .prop_map(|(assert, criteria)| Criteria { assert, criteria });
    (
        assert,
        proptest::collection::vec(prop_oneof![leaf, inner.prop_map(Criterion::Criteria)], 0..3),
    )
        .prop_map(|(assert, criteria)| Criteria { assert, criteria })
}

fn service() -> impl Strategy<Value = Service> {
    let qualification = (
        proptest::collection::vec(proptest::sample::select(Qualifier::ALL.to_vec()), 1..3),
        criteria(),
    )
        .prop_map(|(qualifiers, criteria)| Qualification {
            qualifiers,
            criteria,
        });
    let period = (
        proptest::sample::select(Status::ALL.to_vec()),
        proptest::option::of(proptest::sample::select(Kind::ALL.to_vec())),
        proptest::sample::subsequence(Usage::ALL.to_vec(), 0..=3),
        proptest::collection::vec(qualification, 0..2),
    );
    (
        name(),
        proptest::collection::vec(identity(), 0..3),
        proptest::collection::btree_map(0_i64..4_102_444_800, period, 0..4),
    )
        .prop_map(|(name, identities, periods)| Service {
            name,
            identities,
            periods: periods
                .into_iter()
                .map(|(since, (status, kind, usages, qualifications))| Period {
                    since: Instant(since),
                    status,
                    kind,
                    usages,
                    qualifications,
                })
                .collect(),
        })
}

fn anchors() -> impl Strategy<Value = Anchors> {
    let provider = (name(), proptest::collection::vec(service(), 0..3))
        .prop_map(|(name, services)| Provider { name, services });
    let territory = (issue(), proptest::collection::vec(provider, 0..3));
    (
        issue(),
        proptest::collection::btree_map("[A-Z]{2}", territory, 0..3),
        proptest::collection::btree_set("[A-Z]{2}", 0..3),
        proptest::collection::vec(identity(), 0..3),
    )
        .prop_map(|(lotl, territories, missing, organisation)| Anchors {
            lotl,
            missing: missing
                .into_iter()
                .filter(|code| !territories.contains_key(code))
                .collect(),
            territories: territories
                .into_iter()
                .map(|(code, (issue, providers))| Territory {
                    code,
                    issue,
                    providers,
                })
                .collect(),
            organisation,
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIGN-156. Technique: property-based testing over
    /// arbitrary anchors -- qualifications with criteria two deep and
    /// territories missing among them. Oracle: the round trip -- what is
    /// written reads back as the anchors it was written from.
    #[test]
    fn any_anchors_read_back_as_written(anchors in anchors()) {
        prop_assert_eq!(Anchors::read(&anchors.written()), Ok(anchors));
    }

    /// Verifies: REQ-SIGN-156. Technique: property-based testing over
    /// arbitrary text. Oracle: the reader's contract -- anchors or a
    /// refusal, and anchors read write back as the text they were read
    /// from where it was written by the writer.
    #[test]
    fn any_text_reads_as_anchors_or_a_refusal(text in "\\PC{0,200}") {
        if let Ok(anchors) = Anchors::read(&text) {
            prop_assert_eq!(Anchors::read(&anchors.written()), Ok(anchors));
        }
    }
}
