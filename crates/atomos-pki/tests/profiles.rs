// SPDX-License-Identifier: Apache-2.0

//! The profiles (decision 0346), each held to what its certificates must
//! say -- the oracle OpenSSL's own reading of them, `openssl x509 -text` --
//! and to every refusal it makes before anything is signed: a partition of
//! each profile's inputs, its issuers and its lifetimes at their bounds,
//! and a property of the names a server of the test world is issued for.
//! `GnuTLS`'s `certtool` and the pinned `openssl` command, implementations
//! beside the encoder's, read and verify what the profiles write.

mod common;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use atomos_cryptography::certificate::{AlternativeName, Certificate, Issuer, SigningRequest};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_cryptography::policy::INTERNAL_CERTIFICATES;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::tls::admission::{self, Admitted, Asked};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::profile::{self, BACKDATING, DAY, Profile, Unissued, Usage};
use atomos_pki::spiffe::SpiffeId;
use proptest::strategy::Strategy as _;

use common::Scratch;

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

/// The test world's authority, Ed25519 from a seed, valid a day from
/// [`NOW`], and its key: made once for every case of a property.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn world() -> &'static (Certificate, PrivateKey) {
    static WORLD: std::sync::OnceLock<(Certificate, PrivateKey)> = std::sync::OnceLock::new();
    WORLD.get_or_init(|| {
        let key = PrivateKey::ed25519_from_seed(&[9; 32]).expect("a key");
        let authority = profile::issue(
            &Profile::WorldAuthority {
                name: "atomos test world",
            },
            &key.public().expect("public"),
            Issuer::Itself(&key),
            NOW,
            NOW + DAY,
        )
        .expect("the world's authority");
        (authority, key)
    })
}

/// A server of the test world for `names`, issued by [`world`]'s authority
/// over a key of its own.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn world_server(names: &[&str]) -> Result<Certificate, Unissued> {
    let (authority, authority_key) = world();
    let key = PrivateKey::ed25519_from_seed(&[11; 32]).expect("a key");
    profile::issue(
        &Profile::WorldServer {
            name: "atomos test world server",
            names,
        },
        &key.public().expect("public"),
        Issuer::Authority(authority, authority_key),
        NOW,
        NOW + DAY,
    )
}

/// Whether `name` is in RFC 1034 section 3.5's preferred name syntax as
/// RFC 1123 section 2.1 amends it: labels of one to 63 letters, digits and
/// hyphens, neither first nor last a hyphen, 253 bytes at most and never
/// empty -- RFC 5280 section 4.2.1.6's `dNSName`, written out here apart
/// from the rule the profile reads by.
fn preferred(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Verifies: REQ-CRYPTO-294. Technique: partition. Oracle: reference.
///
/// Escape: ESC-141.
#[test]
fn a_world_server_is_issued_for_hosts_and_addresses_and_for_no_other_name() {
    // Requirement: RFC 5280, 4.2.1.6 -- a dNSName in the preferred name
    // syntax, never empty. Named cases of each class -- a host, an IDNA
    // host, an address of either family, a name out of the syntax, an
    // empty name, and no name at all -- the oracle OpenSSL's own reading of
    // the certificate (`openssl x509 -text`).
    let issued = world_server(&[
        "Clock.example.net",
        "xn--bcher-kva.example",
        "192.0.2.1",
        "::1",
    ])
    .expect("a server");
    assert_eq!(
        issued.dns_names().expect("its names"),
        ["clock.example.net", "xn--bcher-kva.example"]
    );
    assert_eq!(issued.alternative_names(), 4);
    holds(
        &text(&issued),
        &[
            "DNS:clock.example.net, DNS:xn--bcher-kva.example, IP Address:192.0.2.1, IP \
           Address:0:0:0:0:0:0:0:1",
        ],
        &["URI:"],
    );
    for (name, why) in [
        ("bad name_", "\"bad name_\" is no label of a host's name"),
        ("", "a name of no label"),
        ("*.example.net", "\"*\" is no label of a host's name"),
        (
            "fe80::1%eth0",
            "\"fe80::1%eth0\" is no label of a host's name",
        ),
        ("192.0.2.256", "\"256\" is a number"),
    ] {
        let refused = world_server(&["clock.example.net", name]).expect_err("refused");
        assert!(
            matches!(&refused, Unissued::Name { name: named, .. } if named == name),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "{name:?} is no name a server of the test world is issued for: {why}"
            )),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // None at all: its host named in its common name alone.
    let unnamed = world_server(&[]).expect("a server");
    assert_eq!(unnamed.alternative_names(), 0);
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CRYPTO-294. Technique: property. Oracle: specification.
    ///
    /// Property: whatever text a server of the test world is asked for is
    /// issued as an address, or as a host's name in the preferred name
    /// syntax, in lower case, or refused by name -- never written as a
    /// `dNSName` out of that syntax, and never as another form. The texts
    /// drawn: any text, text of every class a host's name tells apart
    /// (letters, digits, hyphens, dots, underscores, wildcards, spaces),
    /// and addresses of either family.
    #[test]
    fn any_name_is_issued_as_a_host_or_an_address_or_refused(
        name in proptest::prop_oneof![
            proptest::prelude::any::<String>(),
            "[a-zA-Z0-9._* -]{0,24}",
            "([a-z0-9-]{1,12}\\.){0,3}[a-zA-Z0-9-]{1,12}\\.?",
            proptest::prelude::any::<std::net::IpAddr>().prop_map(|address| address.to_string()),
        ],
    ) {
        match world_server(&[&name]) {
            Ok(issued) => {
                proptest::prop_assert_eq!(issued.alternative_names(), 1);
                proptest::prop_assert!(issued.uris().expect("its URIs").is_empty());
                let hosts = issued.dns_names().expect("its names");
                if name.parse::<std::net::IpAddr>().is_ok() {
                    // The one name left, an iPAddress.
                    proptest::prop_assert!(hosts.is_empty(), "{name:?}: {hosts:?}");
                } else {
                    let written = name.strip_suffix('.').unwrap_or(&name).to_ascii_lowercase();
                    proptest::prop_assert_eq!(&hosts, &[written]);
                    proptest::prop_assert!(preferred(&hosts[0]), "{:?}", hosts);
                }
            }
            Err(refused) => {
                proptest::prop_assert!(
                    matches!(&refused, Unissued::Name { name: named, .. } if *named == name),
                    "{name:?}: {}",
                    atomos_error::said(&refused)
                );
                proptest::prop_assert!(name.parse::<std::net::IpAddr>().is_err());
            }
        }
    }
}

/// What the pinned `program` says to `arguments`, asserted to have ended
/// content and to have said no error.
fn asked(program: &str, arguments: &[&str]) -> String {
    let words: Vec<&OsStr> = arguments.iter().map(OsStr::new).collect();
    let (content, said) = common::pinned(program, &words);
    assert!(content, "{program} {arguments:?}: {said}");
    assert!(!said.contains("error"), "{program} {arguments:?}: {said}");
    said
}

/// What `certtool -i` says of the certificate in `file`, held to name each
/// of `names` as `GnuTLS` prints them (`DNSname: `, `IPAddress: `, `URI: `;
/// an IDNA name followed by the Unicode `GnuTLS` reads it as).
fn read_by_certtool(file: &Path, names: &[&str]) {
    let said = asked("certtool", &["-i", "--infile", &file.display().to_string()]);
    for name in names {
        assert!(said.contains(name), "{name}: {said}");
    }
}

/// Seconds since 1970, now: what the oracle's certificates begin at, as
/// `certtool` and `openssl` verify at the machine's own time.
fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("a moment")
}

/// Verifies: REQ-CRYPTO-294, REQ-CRYPTO-290. Technique: differential.
/// Oracle: reference -- RFC 5280, 4.2.1.6 and RFC 2986 as implementations
/// other than atomos's read them: `GnuTLS`'s `certtool`, an implementation of
/// X.509 apart from the OpenSSL atomos binds, reads every certificate the
/// profiles write for names -- a host, an IDNA name, an address of either
/// family, a SPIFFE ID, a principal -- each name as it was asked, and every
/// certification request for those names, its self-signature verified;
/// and it verifies each chain for its hosts and purpose -- the test
/// world's server, the project's machine leaf and workload SVID -- as the
/// `openssl` command verifies it strictly (`-x509_strict`), the pinned
/// certificate among them as its own anchor, and checks each request's
/// self-signature. `certtool` takes no anchor that is no authority, so the
/// pinned certificate, which is none (a client takes its key, decision
/// 0098), is read by it, not verified. The admission's certificate is read,
/// not verified as a chain: it is signed by an administrator's key that has
/// no certificate, and a receiver judges it by that key alone
/// (`tls::admission`), the exception the leaf-missing-aki line of the limbo
/// divergences names.
///
/// Its commands are those of the probe that found an empty and an
/// unreadable `dNSName` in a server of the test world (`certtool -i`,
/// `certtool --verify` for a host and a purpose, `openssl verify
/// -x509_strict` for a host or an address). `certtool` reads such a name
/// with an error and still ends content, so each name is held to its
/// output.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one certificate of each profile that writes names, its chain and its request, each asked of both programs in turn"
)]
#[test]
#[ignore = "an oracle: needs certtool, openssl, and the mechanism stage runs it"]
fn certtool_reads_every_name_the_profiles_write_and_both_verify_each_chain() {
    let scratch = Scratch::new("names");
    let from = now() - 60;
    let key = || PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let pem = |certificate: &Certificate| certificate.pem().expect("PEM").into_bytes();
    let path = |file: &PathBuf| file.display().to_string();
    let server_auth = "1.3.6.1.5.5.7.3.1";
    let client_auth = "1.3.6.1.5.5.7.3.2";

    // The test world: its authority, and a server for two hosts -- one an
    // IDNA name -- and an address of either family.
    let (authority_key, clock_key) = (key(), key());
    let authority = profile::issue(
        &Profile::WorldAuthority {
            name: "atomos test world",
        },
        &authority_key.public().expect("public"),
        Issuer::Itself(&authority_key),
        from,
        from + DAY,
    )
    .expect("the world's authority");
    let server = profile::issue(
        &Profile::WorldServer {
            name: "atomos test world clock",
            names: &[
                "clock.example.net",
                "xn--bcher-kva.example",
                "192.0.2.1",
                "::1",
            ],
        },
        &clock_key.public().expect("public"),
        Issuer::Authority(&authority, &authority_key),
        from,
        from + DAY,
    )
    .expect("a server");
    let anchor = path(&scratch.file("world-authority.pem", pem(&authority)));
    let leaf = scratch.file("world-server.pem", pem(&server));
    let chain = path(&scratch.file("world-chain.pem", [pem(&server), pem(&authority)].concat()));
    read_by_certtool(
        &leaf,
        &[
            "DNSname: clock.example.net\n",
            "DNSname: xn--bcher-kva.example (b\u{fc}cher.example)\n",
            "IPAddress: 192.0.2.1\n",
            "IPAddress: ::1\n",
        ],
    );
    let leaf = path(&leaf);
    for host in ["clock.example.net", "xn--bcher-kva.example"] {
        asked(
            "certtool",
            &[
                "--verify",
                "--verify-hostname",
                host,
                "--verify-purpose",
                server_auth,
                "--load-ca-certificate",
                &anchor,
                "--infile",
                &chain,
            ],
        );
        asked(
            "openssl",
            &[
                "verify",
                "-x509_strict",
                "-purpose",
                "sslserver",
                "-verify_hostname",
                host,
                "-CAfile",
                &anchor,
                &leaf,
            ],
        );
    }
    for address in ["192.0.2.1", "::1"] {
        asked(
            "openssl",
            &[
                "verify",
                "-x509_strict",
                "-purpose",
                "sslserver",
                "-verify_ip",
                address,
                "-CAfile",
                &anchor,
                &leaf,
            ],
        );
    }

    // The project's chain: its root, the servers' and the peers'
    // intermediates, a machine's leaf for two names under the domain, one
    // an IDNA name, and a workload's SVID for its SPIFFE ID.
    let (root_key, servers_key, peers_key, machine_key, workload_key) =
        (key(), key(), key(), key(), key());
    let root = profile::issue(
        &Profile::Root {
            domain: &domain(),
            name: "atomos office root",
        },
        &root_key.public().expect("public"),
        Issuer::Itself(&root_key),
        from,
        from + DAY,
    )
    .expect("a root");
    let below_root = |name, usage, key: &PrivateKey| {
        profile::issue(
            &Profile::Intermediate {
                domain: &domain(),
                name,
                usage,
            },
            &key.public().expect("public"),
            Issuer::Authority(&root, &root_key),
            from,
            from + DAY,
        )
        .expect("an intermediate")
    };
    let servers = below_root("atomos office servers", Usage::Serving, &servers_key);
    let peers = below_root("atomos office peers", Usage::Peering, &peers_key);
    let machine = profile::issue(
        &Profile::Leaf {
            domain: &domain(),
            usage: Usage::Serving,
            names: &["gw.office.example.com", "xn--bcher-kva.office.example.com"],
        },
        &machine_key.public().expect("public"),
        Issuer::Authority(&servers, &servers_key),
        from,
        from + DAY,
    )
    .expect("a leaf");
    let id = SpiffeId::in_domain(&domain(), "workload/web").expect("an ID");
    let workload = profile::issue(
        &Profile::Workload {
            domain: &domain(),
            id: &id,
        },
        &workload_key.public().expect("public"),
        Issuer::Authority(&peers, &peers_key),
        from,
        from + DAY,
    )
    .expect("an SVID");
    let root_file = scratch.file("root.pem", pem(&root));
    let servers_file = scratch.file("servers.pem", pem(&servers));
    let machine_file = scratch.file("machine.pem", pem(&machine));
    let machine_chain =
        path(&scratch.file("machine-chain.pem", [pem(&machine), pem(&servers)].concat()));
    let peers_file = scratch.file("peers.pem", pem(&peers));
    for authority in [&root_file, &servers_file, &peers_file] {
        read_by_certtool(authority, &[]);
    }
    let (root_file, servers_file, peers_file) =
        (path(&root_file), path(&servers_file), path(&peers_file));
    read_by_certtool(
        &machine_file,
        &[
            "DNSname: gw.office.example.com\n",
            "DNSname: xn--bcher-kva.office.example.com (b\u{fc}cher.office.example.com)\n",
        ],
    );
    let workload_file = scratch.file("workload.pem", pem(&workload));
    read_by_certtool(
        &workload_file,
        &["URI: spiffe://office.example.com/workload/web\n"],
    );
    // The SVID's chain, for the client a workload is to its peers: the
    // root, the peers' intermediate, the SVID.
    let workload_chain =
        path(&scratch.file("workload-chain.pem", [pem(&workload), pem(&peers)].concat()));
    asked(
        "certtool",
        &[
            "--verify",
            "--verify-purpose",
            client_auth,
            "--load-ca-certificate",
            &root_file,
            "--infile",
            &workload_chain,
        ],
    );
    asked(
        "openssl",
        &[
            "verify",
            "-x509_strict",
            "-purpose",
            "sslclient",
            "-CAfile",
            &root_file,
            "-untrusted",
            &peers_file,
            &path(&workload_file),
        ],
    );
    let machine_file = path(&machine_file);
    for host in ["gw.office.example.com", "xn--bcher-kva.office.example.com"] {
        asked(
            "certtool",
            &[
                "--verify",
                "--verify-hostname",
                host,
                "--verify-purpose",
                server_auth,
                "--load-ca-certificate",
                &root_file,
                "--infile",
                &machine_chain,
            ],
        );
        asked(
            "openssl",
            &[
                "verify",
                "-x509_strict",
                "-purpose",
                "sslserver",
                "-verify_hostname",
                host,
                "-CAfile",
                &root_file,
                "-untrusted",
                &servers_file,
                &machine_file,
            ],
        );
    }

    // A receiver's pinned certificate, signed by its own key for its name;
    // an administrator's admission, for its principal.
    let pinned_key = key();
    let pinned = profile::pinned(
        "gw",
        pinned_key.pem().expect("PEM").expose_secret().as_bytes(),
        from,
    )
    .expect("pinned");
    let pinned_file = scratch.file("pinned.pem", pem(&pinned));
    read_by_certtool(&pinned_file, &["DNSname: gw\n"]);
    let pinned_file = path(&pinned_file);
    // Trusted as itself, by `openssl` alone: `certtool --verify` takes no
    // anchor that is no authority ("The certificate issuer is not a CA"),
    // and a pinned certificate is none -- a receiver's client takes its
    // key, not a chain (decision 0098).
    asked(
        "openssl",
        &[
            "verify",
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "gw",
            "-CAfile",
            &pinned_file,
            &pinned_file,
        ],
    );
    let administrator = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
    let admission = profile::issue(
        &Profile::Admission {
            principal: "update:gw",
        },
        &key().public().expect("public"),
        Issuer::Named("ada", &administrator),
        from,
        from + 600,
    )
    .expect("an admission");
    read_by_certtool(
        &scratch.file("admission.pem", pem(&admission)),
        &["URI: update:gw\n"],
    );

    // A certification request for each set of names a profile takes: the
    // world server's, the machine's, a workload's SPIFFE ID and an
    // admission's principal -- each read by `certtool --crq-info`, every
    // name as it was asked and its self-signature verified, and that
    // checked by `openssl req -verify`.
    let world_hosts = [
        atomos_dns::name::HostName::read("clock.example.net").expect("a host"),
        atomos_dns::name::HostName::read("xn--bcher-kva.example").expect("a host"),
    ];
    let machine_host = atomos_dns::name::HostName::read("gw.office.example.com").expect("a host");
    let requests: [(&str, Vec<AlternativeName<'_>>, &[&str]); 4] = [
        (
            "world",
            vec![
                AlternativeName::Dns(&world_hosts[0]),
                AlternativeName::Dns(&world_hosts[1]),
                AlternativeName::Address("192.0.2.1".parse().expect("an address")),
                AlternativeName::Address("::1".parse().expect("an address")),
            ],
            &[
                "DNSname: clock.example.net\n",
                "DNSname: xn--bcher-kva.example (b\u{fc}cher.example)\n",
                "IPAddress: 192.0.2.1\n",
                "IPAddress: ::1\n",
            ],
        ),
        (
            "machine",
            vec![AlternativeName::Dns(&machine_host)],
            &["DNSname: gw.office.example.com\n"],
        ),
        (
            "workload",
            vec![AlternativeName::Uri(id.as_str())],
            &["URI: spiffe://office.example.com/workload/web\n"],
        ),
        (
            "admission",
            vec![AlternativeName::Uri("update:gw")],
            &["URI: update:gw\n"],
        ),
    ];
    let asking_key = key();
    for (name, names, said) in &requests {
        let request = SigningRequest::signed(
            None,
            names,
            &asking_key.public().expect("public"),
            |information| asking_key.sign(information),
        )
        .expect("a request");
        let file = path(&scratch.file(&format!("{name}.csr"), request.der()));
        let read = asked("certtool", &["--crq-info", "--inder", "--infile", &file]);
        for one in said.iter().chain(&["Self signature: verified"]) {
            assert!(read.contains(one), "{name}: {one}: {read}");
        }
        asked(
            "openssl",
            &["req", "-inform", "DER", "-in", &file, "-noout", "-verify"],
        );
    }
}
