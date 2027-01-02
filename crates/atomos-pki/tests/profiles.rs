// SPDX-License-Identifier: Apache-2.0

//! The profiles (decision 0346), each held to what its certificates must
//! say -- the oracle OpenSSL's own reading of them, `openssl x509 -text` --
//! and to every refusal it makes before anything is signed: a partition of
//! each profile's inputs, its issuers and its lifetimes at their bounds.

use std::path::Path;

use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_cryptography::policy::INTERNAL_CERTIFICATES;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::tls::admission::{self, Admitted, Asked};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::profile::{self, BACKDATING, DAY, Profile, Unissued, Usage};
use atomos_pki::spiffe::SpiffeId;

/// 2026-12-22 00:00:00 UTC.
const NOW: i64 = 1_797_897_600;

/// The project domain of these tests.
fn domain() -> ProjectDomain {
    ProjectDomain::read("office.example.com").expect("a domain")
}

/// A root of the project's, its certificate and its key.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn root() -> (Certificate, PrivateKey) {
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let certificate = profile::issue(
        &Profile::Root {
            domain: &domain(),
            name: "atomos office root",
        },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        NOW - BACKDATING,
        profile::root_until(NOW - BACKDATING),
    )
    .expect("a root");
    (certificate, key)
}

/// The root's intermediate for `usage`, a year, and its key.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn intermediate(usage: Usage) -> (Certificate, PrivateKey) {
    let (root, root_key) = root();
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let certificate = profile::issue(
        &Profile::Intermediate {
            domain: &domain(),
            name: "atomos office servers",
            usage,
        },
        &key.public().expect("public"),
        Issuer::Authority(&root, &root_key),
        NOW - BACKDATING,
        NOW - BACKDATING + INTERNAL_CERTIFICATES.intermediate_days * DAY,
    )
    .expect("an intermediate");
    (certificate, key)
}

/// What `openssl x509 -text` says of `certificate`.
fn text(certificate: &Certificate) -> String {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("certificate.pem");
    std::fs::write(&path, certificate.pem().expect("PEM")).expect("written");
    said(&["x509", "-noout", "-text", "-in"], &path)
}

/// What the `openssl` program says to `arguments` and `path`.
fn said(arguments: &[&str], path: &Path) -> String {
    let done = atomos_testkit::run::command("openssl")
        .args(arguments)
        .arg(path)
        .output()
        .expect("openssl runs");
    assert!(done.status.success(), "{done:?}");
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// Whether `text` says each of `meant`, and none of `not`.
fn holds(text: &str, meant: &[&str], not: &[&str]) {
    for one in meant {
        assert!(text.contains(one), "{one}: {text}");
    }
    for one in not {
        assert!(!text.contains(one), "not {one}: {text}");
    }
}

#[test]
fn the_project_s_chain_says_what_its_profiles_say_and_nothing_else() {
    // Requirement: Q-365, Q-202, decision 0346 -- the root and its
    // intermediates permit the project domain alone, as names and as the
    // SPIFFE trust domain of URIs, and exclude every address; one intermediate below the root, none below one; each for
    // one usage; ECDSA P-384 with SHA-384, the policy's.
    let (root, _) = root();
    holds(
        &text(&root),
        &[
            "Signature Algorithm: ecdsa-with-SHA384",
            "NIST CURVE: P-384",
            "CA:TRUE, pathlen:1",
            "Certificate Sign, CRL Sign",
            "Permitted:\n                  DNS:office.example.com\n                  \
             URI:office.example.com\n",
            "IP:0.0.0.0/0.0.0.0",
            "Subject: CN=atomos office root",
        ],
        &["Extended Key Usage", "Subject Alternative Name"],
    );
    for (usage, words) in [
        (Usage::Serving, "TLS Web Server Authentication\n"),
        (Usage::Client, "TLS Web Client Authentication\n"),
        (
            Usage::Peering,
            "TLS Web Server Authentication, TLS Web Client Authentication\n",
        ),
    ] {
        let (middle, middle_key) = intermediate(usage);
        holds(
            &text(&middle),
            &["CA:TRUE, pathlen:0", words, "DNS:office.example.com"],
            &[],
        );
        let key = profile::key(KeyKind::probe(
            atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
        ))
        .expect("a key");
        let leaf = profile::issue(
            &Profile::Leaf {
                domain: &domain(),
                usage,
                names: &[
                    "GW.office.example.com",
                    "gw.lan.office.example.com",
                    "gw.office.example.com",
                ],
            },
            &key.public().expect("public"),
            Issuer::Authority(&middle, &middle_key),
            NOW,
            NOW + DAY,
        )
        .expect("a leaf");
        // Each name once, in lower case, in its order; no subject, the
        // names critical (RFC 5280, 4.2.1.6).
        assert_eq!(
            leaf.dns_names().expect("its names"),
            ["gw.office.example.com", "gw.lan.office.example.com"]
        );
        holds(
            &text(&leaf),
            &[
                "CA:FALSE",
                "Digital Signature",
                words,
                "X509v3 Subject Alternative Name: critical",
            ],
            &["Name Constraints", "Certificate Sign", "Subject: CN"],
        );
    }
    assert_eq!(Usage::Serving.group(), "servers");
    assert_eq!(Usage::Peering.group(), "peers");
    assert_eq!(Usage::Client.group(), "clients");
}

#[test]
fn a_leaf_is_refused_for_an_address_a_name_outside_the_domain_a_bad_name_or_none() {
    // Partition of a leaf's names (Q-365): under the domain (issued), an
    // address of either family, outside the domain -- a suffix by text
    // alone among them -- no host's name, and none at all.
    let (middle, middle_key) = intermediate(Usage::Serving);
    let issued = |names: &[&str]| {
        let key = profile::key(KeyKind::probe(
            atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
        ))
        .expect("a key");
        profile::issue(
            &Profile::Leaf {
                domain: &domain(),
                usage: Usage::Serving,
                names,
            },
            &key.public().expect("public"),
            Issuer::Authority(&middle, &middle_key),
            NOW,
            NOW + DAY,
        )
    };
    for address in ["192.0.2.7", "2001:db8::7"] {
        let refused = issued(&["gw.office.example.com", address]).expect_err("an address");
        assert!(
            matches!(refused, Unissued::Address { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{address} is an address, which the project's CA certifies for nobody: a server \
                 is asked by its name under the project domain"
            )
        );
    }
    for outside in ["bank.example.net", "evil-office.example.com", "example.com"] {
        let refused = issued(&[outside]).expect_err("outside");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{outside} is outside the project domain office.example.com, which is all the \
                 project's CA vouches for (Q-365)"
            )
        );
    }
    let refused = issued(&["*.office.example.com"]).expect_err("a wildcard");
    assert!(
        atomos_error::said(&refused).starts_with(
            "\"*.office.example.com\" is no name a machine's certificate is issued for: "
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = issued(&[]).expect_err("nameless");
    assert_eq!(
        atomos_error::said(&refused),
        "a machine's certificate names no one"
    );
}

#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn each_profile_is_signed_by_its_kind_of_issuer_alone() {
    // Combinatorial: every profile against an issuer of the wrong kind.
    let (middle, middle_key) = intermediate(Usage::Serving);
    let key = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let public = key.public().expect("public");
    let domain = domain();
    let id = SpiffeId::in_domain(&domain, "workload/web").expect("an ID");
    let profiles = [
        Profile::Root {
            domain: &domain,
            name: "r",
        },
        Profile::Pinned { name: "gw" },
        Profile::SecureBootSigner { name: "db" },
        Profile::ClusterAuthority { name: "c" },
        Profile::WorldAuthority { name: "w" },
        Profile::Intermediate {
            domain: &domain,
            name: "i",
            usage: Usage::Client,
        },
        Profile::Leaf {
            domain: &domain,
            usage: Usage::Serving,
            names: &["gw.office.example.com"],
        },
        Profile::Workload {
            domain: &domain,
            id: &id,
        },
        Profile::WorldServer {
            name: "s",
            names: &["s.example"],
        },
        Profile::Admission {
            principal: "update:gw",
        },
    ];
    for profile in &profiles {
        let wrong = match profile {
            Profile::Root { .. }
            | Profile::Pinned { .. }
            | Profile::SecureBootSigner { .. }
            | Profile::ClusterAuthority { .. }
            | Profile::WorldAuthority { .. } => Issuer::Authority(&middle, &middle_key),
            Profile::Admission { .. } => Issuer::Itself(&key),
            _ => Issuer::Named("ada", &key),
        };
        let refused = profile::issue(profile, &public, wrong, NOW, NOW + 60).expect_err("refused");
        assert!(
            matches!(refused, Unissued::Issuer { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).starts_with(profile.said()),
            "{}",
            atomos_error::said(&refused)
        );
    }
    assert_eq!(
        profile::issue(&profiles[0], &public, Issuer::Named("ada", &key), NOW, NOW)
            .expect_err("refused")
            .to_string(),
        "the project's root is signed by its own key"
    );
}

#[test]
fn a_root_s_lifetime_is_held_to_the_policy() {
    // Boundary values of the policy's lifetimes: at the bound issued, a
    // second past it refused.
    let domain = domain();
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let public = key.public().expect("public");
    let root = Profile::Root {
        domain: &domain,
        name: "r",
    };
    let latest = INTERNAL_CERTIFICATES.root_latest;
    profile::issue(&root, &public, Issuer::Itself(&key), latest - DAY, latest).expect("at the end");
    let refused = profile::issue(
        &root,
        &public,
        Issuer::Itself(&key),
        latest - DAY,
        latest + 1,
    )
    .expect_err("past it");
    assert!(
        atomos_error::said(&refused).ends_with(
            "a root ends on 2035-12-31 at the latest, when NIST IR 8547 ends its algorithm"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let days = INTERNAL_CERTIFICATES.root_days * DAY;
    profile::issue(
        &root,
        &public,
        Issuer::Itself(&key),
        NOW - 10 * days,
        NOW - 9 * days,
    )
    .expect("ten years");
    let refused = profile::issue(
        &root,
        &public,
        Issuer::Itself(&key),
        NOW - 2 * days,
        NOW - days + 1,
    )
    .expect_err("longer");
    assert!(
        refused
            .to_string()
            .ends_with("a root lives 3650 days at the most"),
        "{}",
        atomos_error::said(&refused)
    );
    // A root made now ends ten years on or on the policy's last day,
    // whichever comes first.
    assert_eq!(profile::root_until(NOW), latest.min(NOW + days));
    assert_eq!(profile::root_until(latest), latest);
    // Ends before it begins: refused for every profile.
    let refused =
        profile::issue(&root, &public, Issuer::Itself(&key), NOW, NOW - 1).expect_err("backwards");
    assert!(
        refused
            .to_string()
            .ends_with("it would end before it begins"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn an_intermediate_s_lifetime_is_held_to_the_policy_and_its_root() {
    let domain = domain();
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let public = key.public().expect("public");
    let (root_certificate, root_key) = self::root();
    let middle = Profile::Intermediate {
        domain: &domain,
        name: "i",
        usage: Usage::Serving,
    };
    let year = INTERNAL_CERTIFICATES.intermediate_days * DAY;
    let authority = Issuer::Authority(&root_certificate, &root_key);
    profile::issue(&middle, &public, authority, NOW, NOW + year).expect("a year");
    let refused =
        profile::issue(&middle, &public, authority, NOW, NOW + year + 1).expect_err("longer");
    assert!(
        refused
            .to_string()
            .ends_with("an intermediate lives 365 days at the most"),
        "{}",
        atomos_error::said(&refused)
    );
    // Never past its root.
    let ends = root_certificate.not_after().expect("its end");
    let refused = profile::issue(&middle, &public, authority, ends - DAY, ends + 1)
        .expect_err("past its root");
    assert!(
        atomos_error::said(&refused).ends_with(&format!(
            "it would outlive its issuer, which ends at {ends}"
        )),
        "{}",
        atomos_error::said(&refused)
    );
}

#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn an_admission_s_lifetime_is_what_a_receiver_takes() {
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let public = key.public().expect("public");
    let administrator = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
    let admission = Profile::Admission {
        principal: "update:gw",
    };
    // A span past what an i64 holds: refused, never an overflow.
    let refused = profile::issue(
        &admission,
        &public,
        Issuer::Named("ada", &administrator),
        i64::MIN,
        0,
    )
    .expect_err("longer than any");
    assert!(
        atomos_error::said(&refused)
            .ends_with("an admission lives 3600 seconds at the most, all a receiver takes"),
        "{}",
        atomos_error::said(&refused)
    );
    profile::issue(
        &admission,
        &public,
        Issuer::Named("ada", &administrator),
        NOW,
        NOW + admission::LONGEST,
    )
    .expect("an hour");
    let refused = profile::issue(
        &admission,
        &public,
        Issuer::Named("ada", &administrator),
        NOW,
        NOW + admission::LONGEST + 1,
    )
    .expect_err("longer");
    assert!(
        refused
            .to_string()
            .ends_with("an admission lives 3600 seconds at the most, all a receiver takes"),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = profile::issue(
        &Profile::Admission { principal: "" },
        &public,
        Issuer::Named("ada", &administrator),
        NOW,
        NOW + 60,
    )
    .expect_err("nameless");
    assert_eq!(
        atomos_error::said(&refused),
        "an administrator's admission names no one"
    );
}

#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn an_admission_is_what_a_receiver_takes_and_no_more() {
    // Requirement: decision 0098 -- the profile's certificate is judged
    // admitted by the receiver's own judgement, the oracle.
    let administrator = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
    let now = NOW + 100;
    let credential = profile::admitted(
        &administrator,
        &Asked {
            administrator: "ada",
            principal: "update:gw",
            from: now - 300,
            until: now + 600,
        },
    )
    .expect("issued");
    let shown = credential.certificate().expect("DER");
    let raw: [u8; 32] = administrator
        .public()
        .expect("public")
        .raw()
        .expect("raw")
        .try_into()
        .expect("32 bytes");
    let admission = admission::judged(
        &shown,
        &[Admitted {
            name: "ada".to_owned(),
            key: raw,
            until: now + DAY,
        }],
        &["update:gw".to_owned()],
        now,
    )
    .expect("admitted");
    assert_eq!(
        (
            admission.administrator.as_str(),
            admission.principal.as_str()
        ),
        ("ada", "update:gw")
    );
    let read = Certificate::read_der(&shown).expect("read");
    assert_eq!(read.uris().expect("its names"), ["update:gw"]);
    assert_eq!(read.subject_common_name(), None);
    assert_eq!(read.issuer_common_name().as_deref(), Some("ada"));
    holds(
        &text(&read),
        &[
            "X509v3 Subject Alternative Name: critical",
            "TLS Web Client Authentication\n",
            "Signature Algorithm: ED25519",
            "NIST CURVE: P-384",
        ],
        &["TLS Web Server Authentication"],
    );
}

#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn an_admission_is_issued_by_an_ed25519_key_in_pem_and_by_no_other_kind() {
    // Requirement: decision 0098 -- a receiver admits an issuer by its
    // Ed25519 key alone; the receiver's own judgement is the oracle.
    let administrator = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
    let now = NOW + 100;
    let asked = Asked {
        administrator: "ada",
        principal: "files",
        from: now - 300,
        until: now + 600,
    };
    let pem = administrator.pem().expect("PEM");
    let credential = profile::admitted_by(pem.expose_secret().as_bytes(), &asked).expect("issued");
    let raw: [u8; 32] = administrator
        .public()
        .expect("public")
        .raw()
        .expect("raw")
        .try_into()
        .expect("32 bytes");
    let admission = admission::judged(
        &credential.certificate().expect("DER"),
        &[Admitted {
            name: "ada".to_owned(),
            key: raw,
            until: now + DAY,
        }],
        &["files".to_owned()],
        now,
    )
    .expect("admitted");
    assert_eq!(
        (
            admission.administrator.as_str(),
            admission.principal.as_str()
        ),
        ("ada", "files")
    );
    let other = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let other = other.pem().expect("PEM");
    assert!(matches!(
        profile::admitted_by(other.expose_secret().as_bytes(), &asked),
        Err(Unissued::AdmittingKind)
    ));
    assert!(matches!(
        profile::admitted_by(b"no key", &asked),
        Err(Unissued::Cryptography(_))
    ));
}

#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn the_pinned_the_signer_s_and_the_world_s_certificates_say_their_profile() {
    let key = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let pem = key.pem().expect("PEM");
    let pinned = profile::pinned("GW", pem.expose_secret().as_bytes(), NOW).expect("pinned");
    assert_eq!(pinned.dns_names().expect("its names"), ["gw"]);
    assert!(pinned.certifies(&key));
    assert_eq!(
        (
            pinned.not_before().expect("from"),
            pinned.not_after().expect("until")
        ),
        (NOW, NOW + DAY)
    );
    assert!(pinned.signed_itself().expect("checked"));
    let refused =
        profile::pinned(&"a".repeat(64), pem.expose_secret().as_bytes(), NOW).expect_err("no name");
    assert!(
        matches!(refused, Unissued::Name { .. }),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = profile::pinned("gw", b"no key", NOW).expect_err("no key");
    assert!(
        matches!(refused, Unissued::Cryptography(_)),
        "{}",
        atomos_error::said(&refused)
    );

    let rsa = PrivateKey::made(KeyKind::probe(Kind::Rsa(RsaBits::B3072))).expect("a key");
    let signer = profile::issue(
        &Profile::SecureBootSigner {
            name: "atomos lobby db",
        },
        &rsa.public().expect("public"),
        Issuer::Itself(&rsa),
        NOW,
        NOW + DAY,
    )
    .expect("a signer");
    holds(
        &text(&signer),
        &[
            "Subject: CN=atomos lobby db",
            "CA:FALSE",
            "Digital Signature",
        ],
        &["Subject Alternative Name", "Extended Key Usage"],
    );

    let world_key = PrivateKey::ed25519_from_seed(&[7; 32]).expect("a key");
    let world = |_| {
        profile::issue(
            &Profile::WorldAuthority {
                name: "atomos test world",
            },
            &world_key.public().expect("public"),
            Issuer::Itself(&world_key),
            NOW,
            NOW + DAY,
        )
        .expect("the world's authority")
        .der()
        .expect("DER")
    };
    // Its serial fixed: the same certificate at every run.
    assert_eq!(world(0), world(1));
    let authority = Certificate::read_der(&world(0)).expect("read");
    assert_eq!(authority.serial().expect("serial"), [1]);
    let server_key = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
    let server = profile::issue(
        &Profile::WorldServer {
            name: "atomos test world clock",
            names: &["clock.example.net", "10.0.0.123"],
        },
        &server_key.public().expect("public"),
        Issuer::Authority(&authority, &world_key),
        NOW,
        NOW + DAY,
    )
    .expect("a server");
    holds(
        &text(&server),
        &[
            "DNS:clock.example.net, IP Address:10.0.0.123",
            "TLS Web Server Authentication",
        ],
        &[],
    );
}

#[test]
fn a_cluster_s_authority_signs_in_its_own_name_too_and_lives_as_a_root() {
    // A cluster's authority (decision 0148): its key's every use, an
    // authority with none below it, no names and no constraint -- and the
    // root's lifetimes at their bounds, the policy's (decision 0346).
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let public = key.public().expect("public");
    let authority = Profile::ClusterAuthority {
        name: "atomos office server-ca",
    };
    let made = profile::issue(
        &authority,
        &public,
        Issuer::Itself(&key),
        NOW - BACKDATING,
        profile::root_until(NOW - BACKDATING),
    )
    .expect("an authority");
    assert!(made.signed_itself().expect("checked"));
    holds(
        &text(&made),
        &[
            "Subject: CN=atomos office server-ca",
            "X509v3 Key Usage: critical\n                Digital Signature, Certificate Sign, CRL Sign",
            "X509v3 Basic Constraints: critical\n                CA:TRUE, pathlen:0",
        ],
        &[
            "Subject Alternative Name",
            "Extended Key Usage",
            "Name Constraints",
        ],
    );
    let latest = INTERNAL_CERTIFICATES.root_latest;
    profile::issue(
        &authority,
        &public,
        Issuer::Itself(&key),
        latest - DAY,
        latest,
    )
    .expect("at the end");
    let refused = profile::issue(
        &authority,
        &public,
        Issuer::Itself(&key),
        latest - DAY,
        latest + 1,
    )
    .expect_err("past it");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "a cluster's authority would be valid from {} to {}, seconds since 1970: a root \
             ends on 2035-12-31 at the latest, when NIST IR 8547 ends its algorithm",
            latest - DAY,
            latest + 1
        )
    );
    let days = INTERNAL_CERTIFICATES.root_days * DAY;
    profile::issue(
        &authority,
        &public,
        Issuer::Itself(&key),
        NOW - 10 * days,
        NOW - 9 * days,
    )
    .expect("ten years");
    let refused = profile::issue(
        &authority,
        &public,
        Issuer::Itself(&key),
        NOW - 2 * days,
        NOW - days + 1,
    )
    .expect_err("longer");
    assert!(
        refused
            .to_string()
            .ends_with("a root lives 3650 days at the most"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_workload_s_svid_is_signed_by_the_peers_intermediate_alone() {
    // Requirement: decision 0346 -- an SVID serves both ends, and OpenSSL
    // holds every intermediate's extended key usage to the handshake, so
    // an SVID under the servers' or the clients' intermediate would fail
    // one end. Partition of the issuer's usage.
    let domain = domain();
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let id = SpiffeId::in_domain(&domain, "workload/web").expect("an ID");
    for above in [Usage::Serving, Usage::Client] {
        let (middle, middle_key) = intermediate(above);
        let refused = profile::issue(
            &Profile::Workload {
                domain: &domain,
                id: &id,
            },
            &key.public().expect("public"),
            Issuer::Authority(&middle, &middle_key),
            NOW,
            NOW + DAY,
        )
        .expect_err("another usage's intermediate");
        assert_eq!(
            atomos_error::said(&refused),
            "a workload's SVID for peers is signed by the intermediate for peers alone"
        );
    }
}

#[test]
fn a_workload_s_svid_names_its_spiffe_id_alone_in_the_project_s_trust_domain() {
    // The X.509-SVID standard, 4: one URI SAN, no authority, both ends.
    let (middle, middle_key) = intermediate(Usage::Peering);
    let domain = domain();
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let id = SpiffeId::in_domain(&domain, "workload/web").expect("an ID");
    let svid = profile::issue(
        &Profile::Workload {
            domain: &domain,
            id: &id,
        },
        &key.public().expect("public"),
        Issuer::Authority(&middle, &middle_key),
        NOW,
        NOW + DAY,
    )
    .expect("an SVID");
    assert_eq!(
        svid.uris().expect("its names"),
        ["spiffe://office.example.com/workload/web"]
    );
    assert_eq!(svid.alternative_names(), 1);
    holds(
        &text(&svid),
        &[
            "X509v3 Subject Alternative Name: critical",
            "CA:FALSE",
            "TLS Web Server Authentication, TLS Web Client Authentication",
        ],
        &["Subject: CN"],
    );
    let foreign = SpiffeId::read("spiffe://example.net/workload/web").expect("an ID");
    let refused = profile::issue(
        &Profile::Workload {
            domain: &domain,
            id: &foreign,
        },
        &key.public().expect("public"),
        Issuer::Authority(&middle, &middle_key),
        NOW,
        NOW + DAY,
    )
    .expect_err("foreign");
    assert!(
        matches!(refused, Unissued::Identity(_)),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).starts_with("a workload's SVID: "),
        "{}",
        atomos_error::said(&refused)
    );
    // Its trust domain alone names no workload: a leaf SVID's ID has a
    // path (X.509-SVID, 2).
    let bare = SpiffeId::read("spiffe://office.example.com").expect("an ID");
    let refused = profile::issue(
        &Profile::Workload {
            domain: &domain,
            id: &bare,
        },
        &key.public().expect("public"),
        Issuer::Authority(&middle, &middle_key),
        NOW,
        NOW + DAY,
    )
    .expect_err("pathless");
    assert_eq!(
        atomos_error::said(&refused),
        "a workload's SVID: spiffe://office.example.com names its trust domain alone, where a \
         workload's SVID names a path in it (X.509-SVID, 2)"
    );
}

#[test]
fn a_leaf_is_signed_by_its_own_usage_s_intermediate_alone() {
    // Requirement: decision 0346 -- each intermediate for one usage, and
    // its leaves of that usage. Combinatorial: every leaf usage under every
    // intermediate usage, and under the root itself.
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let public = key.public().expect("public");
    let domain = domain();
    let usages = [Usage::Serving, Usage::Peering, Usage::Client];
    for above in usages {
        let (middle, middle_key) = intermediate(above);
        for usage in usages {
            let issued = profile::issue(
                &Profile::Leaf {
                    domain: &domain,
                    usage,
                    names: &["gw.office.example.com"],
                },
                &public,
                Issuer::Authority(&middle, &middle_key),
                NOW,
                NOW + DAY,
            );
            if usage == above {
                issued.expect("its own intermediate's");
            } else {
                let refused = issued.expect_err("another usage's");
                assert_eq!(
                    atomos_error::said(&refused),
                    format!(
                        "a machine's certificate for {} is signed by the intermediate for {} alone",
                        usage.group(),
                        usage.group()
                    )
                );
            }
        }
    }
    let (root, root_key) = root();
    let refused = profile::issue(
        &Profile::Leaf {
            domain: &domain,
            usage: Usage::Serving,
            names: &["gw.office.example.com"],
        },
        &public,
        Issuer::Authority(&root, &root_key),
        NOW,
        NOW + DAY,
    )
    .expect_err("the root");
    assert!(
        matches!(refused, Unissued::Usage { .. }),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_machine_name_of_63_bytes_is_certified_whole() {
    // Boundary of RFC 1123's label (63 bytes), longer than a common name
    // may be (64 bytes in all): a leaf names it among its alternative
    // names alone, and verifies for it.
    let (middle, middle_key) = intermediate(Usage::Serving);
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let host = format!("{}.lan.office.example.com", "m".repeat(63));
    let leaf = profile::issue(
        &Profile::Leaf {
            domain: &domain(),
            usage: Usage::Serving,
            names: &[host.as_str()],
        },
        &key.public().expect("public"),
        Issuer::Authority(&middle, &middle_key),
        NOW,
        NOW + DAY,
    )
    .expect("a leaf");
    assert_eq!(
        leaf.dns_names().expect("its names"),
        std::slice::from_ref(&host)
    );
    assert_eq!(leaf.subject_common_name(), None);
}

/// A machine without randomness draws no key and no serial, so it issues
/// nothing: what the cryptography refused -- OpenSSL's generator among its
/// reasons, which no test can take from a machine, so another refusal of
/// OpenSSL's stands in for it -- is what the profile says, whole, its words
/// and nothing of the profile's own (decision 0346).
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn a_profile_without_randomness_issues_nothing_and_says_why() {
    let refused = PrivateKey::read_pem(b"no key")
        .map(|_| ())
        .expect_err("refused");
    let words = refused.to_string();
    assert_ne!(words, "");
    let unissued = Unissued::from(refused);
    assert!(
        matches!(unissued, Unissued::Cryptography(_)),
        "{}",
        atomos_error::said(&unissued)
    );
    assert_eq!(atomos_error::said(&unissued), words);
}

#[test]
fn a_key_of_the_chain_is_made_of_a_kind_of_the_project_s_certificates_alone() {
    // Verifies: decision 0346 (every certificate's key of the policy's
    // kind) by the register's kinds (M4.62).
    // Technique: partition of the kinds by purpose (oracle: the register's
    // purpose of each, the project's certificates' algorithm).
    for kind in KeyKind::ALL {
        let made = profile::key(kind);
        if kind.row().purpose == atomos_cryptography::policy::Purpose::InternalCertificates {
            let key = made.expect("a key of the chain");
            assert_eq!(
                key.kind(),
                Some(atomos_cryptography::policy::INTERNAL_CERTIFICATES.key),
                "{kind:?}"
            );
        } else {
            let refused = made.map(|_| ()).expect_err("no key of the chain");
            assert!(matches!(refused, Unissued::Chain { kind: word } if word == kind.word()));
            assert_eq!(
                refused.to_string(),
                format!(
                    "a key of the kind {} is no key of the project's chain",
                    kind.word()
                )
            );
        }
    }
    // A test's probe of the chain's algorithm is a key of the chain; a
    // probe of another is not (the review's finding 7).
    let chain = atomos_cryptography::policy::INTERNAL_CERTIFICATES.key;
    let key = profile::key(KeyKind::probe(chain)).expect("a probe of the chain");
    assert_eq!(key.kind(), Some(chain));
    let refused = profile::key(KeyKind::probe(atomos_cryptography::key::Kind::Ed25519))
        .map(|_| ())
        .expect_err("a probe of another algorithm");
    assert!(matches!(refused, Unissued::Chain { kind: "probe" }));
}
