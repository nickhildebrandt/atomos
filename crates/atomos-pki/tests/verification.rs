// SPDX-License-Identifier: Apache-2.0

//! Chain verification for a profile (decision 0346) and the project
//! domain's matcher (Q-365), held to their oracles: OpenSSL's verifier for
//! chains the profiles issued and for breakers no profile issues -- a leaf
//! a stolen intermediate's key signs outside the domain, for the wrong
//! handshake, or for another workload -- and RFC 5280's `dNSName` subtree,
//! written as its specification, for the matcher: exhaustively over a small
//! alphabet, by property over generated names, and differentially against
//! OpenSSL's own name-constraint check.

use atomos_cryptography::certificate::{
    self, AlternativeName, Certificate, ExtendedKeyUsage, Issuer, Request, Role, Serial,
    Verification,
};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_pki::domain::{HostName, ProjectDomain};
use atomos_pki::profile::{self, BACKDATING, DAY, Profile, Usage};
use atomos_pki::spiffe::SpiffeId;
use atomos_pki::verification::{Expected, Subject, Unverified, verify};
use proptest::prelude::*;
use proptest::strategy::ValueTree as _;

/// 2026-12-22 00:00:00 UTC.
const NOW: i64 = 1_797_897_600;

/// `name` read as a host's name by DNS's one rule, its case kept: the one
/// form of a DNS name the encoder writes.
fn dns(name: &str) -> atomos_dns::name::HostName {
    atomos_dns::name::HostName::read(name).expect("a host's name")
}

/// A chain of the project's: its root and an intermediate for `usage`,
/// with the intermediate's key.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
struct Chain {
    domain: ProjectDomain,
    root: Certificate,
    middle: Certificate,
    middle_key: PrivateKey,
}

impl Chain {
    fn new(domain: &str, usage: Usage) -> Self {
        let domain = ProjectDomain::read(domain).expect("a domain");
        let root_key = profile::key(KeyKind::probe(
            atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
        ))
        .expect("a key");
        let root = profile::issue(
            &Profile::Root {
                domain: &domain,
                name: "root",
            },
            &root_key.public().expect("public"),
            Issuer::Itself(&root_key),
            NOW - BACKDATING,
            profile::root_until(NOW - BACKDATING),
        )
        .expect("a root");
        let middle_key = profile::key(KeyKind::probe(
            atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
        ))
        .expect("a key");
        let middle = profile::issue(
            &Profile::Intermediate {
                domain: &domain,
                name: "middle",
                usage,
            },
            &middle_key.public().expect("public"),
            Issuer::Authority(&root, &root_key),
            NOW - BACKDATING,
            NOW + 30 * DAY,
        )
        .expect("an intermediate");
        Self {
            domain,
            root,
            middle,
            middle_key,
        }
    }

    /// A leaf of the profile's for `names`.
    fn leaf(&self, usage: Usage, names: &[&str]) -> Certificate {
        let key = profile::key(KeyKind::probe(
            atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
        ))
        .expect("a key");
        profile::issue(
            &Profile::Leaf {
                domain: &self.domain,
                usage,
                names,
            },
            &key.public().expect("public"),
            Issuer::Authority(&self.middle, &self.middle_key),
            NOW,
            NOW + DAY,
        )
        .expect("a leaf")
    }

    /// A leaf no profile issues -- what the intermediate's key, taken from
    /// a machine, signs -- for `names` and `usage`.
    fn forged(&self, usage: ExtendedKeyUsage, names: &[AlternativeName<'_>]) -> Certificate {
        self.signed(None, usage, names)
    }

    /// The same, with `subject` its common name.
    #[expect(
        clippy::disallowed_types,
        reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
    )]
    fn signed(
        &self,
        subject: Option<&str>,
        usage: ExtendedKeyUsage,
        names: &[AlternativeName<'_>],
    ) -> Certificate {
        let key = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        #[expect(
            clippy::disallowed_methods,
            reason = "a breaker: what a stolen intermediate's key signs, past every profile (decision 0346)"
        )]
        certificate::issue(
            &Request {
                subject,
                serial: Serial::Random,
                from: NOW,
                until: NOW + DAY,
                role: Role::Leaf,
                usage: Some(usage),
                names,
                permitted: None,
            },
            &key.public().expect("public"),
            Issuer::Authority(&self.middle, &self.middle_key),
        )
        .expect("signed")
    }

    /// `leaf` verified against the chain for `usage` and `subject`.
    fn verified(
        &self,
        leaf: &Certificate,
        usage: Usage,
        subject: Subject<'_>,
    ) -> Result<(), Unverified> {
        verify(
            leaf,
            std::slice::from_ref(&self.middle),
            std::slice::from_ref(&self.root),
            &Expected {
                domain: &self.domain,
                usage,
                subject,
                at: Some(NOW + 60),
            },
        )
    }
}

#[test]
fn a_chain_the_profiles_issued_verifies_for_its_handshake_and_its_name() {
    let chain = Chain::new("office.example.com", Usage::Serving);
    let leaf = chain.leaf(Usage::Serving, &["gw.office.example.com"]);
    chain
        .verified(
            &leaf,
            Usage::Serving,
            Subject::Host("gw.office.example.com"),
        )
        .expect("verified");
    chain
        .verified(&leaf, Usage::Serving, Subject::Any)
        .expect("any of the project's names");
    // Another name than the leaf's: OpenSSL's host check refuses it.
    let refused = chain
        .verified(
            &leaf,
            Usage::Serving,
            Subject::Host("nas.office.example.com"),
        )
        .expect_err("another host");
    assert!(
        matches!(refused, Unverified::Chain(_)),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).contains("hostname mismatch"),
        "{}",
        atomos_error::said(&refused)
    );
    // A server's chain is no client's: the intermediate's usage and the
    // leaf's are held by OpenSSL's purpose, both of them.
    let refused = chain
        .verified(&leaf, Usage::Client, Subject::Any)
        .expect_err("not a client");
    assert!(
        refused
            .to_string()
            .contains("unsuitable certificate purpose"),
        "{}",
        atomos_error::said(&refused)
    );
    // A pair's member is both, and verifies as both.
    let pair = Chain::new("office.example.com", Usage::Peering);
    let member = pair.leaf(Usage::Peering, &["gw-a.lan.office.example.com"]);
    pair.verified(&member, Usage::Peering, Subject::Any)
        .expect("both ends");
    // A client's leaf under the servers' intermediate is no server's: the
    // intermediate's extended key usage holds it, though the leaf names
    // both.
    let forged = chain.forged(
        ExtendedKeyUsage::ServerAndClient,
        &[AlternativeName::Dns(&dns("gw.office.example.com"))],
    );
    let refused = chain
        .verified(&forged, Usage::Peering, Subject::Any)
        .expect_err("the intermediate serves");
    assert!(
        refused
            .to_string()
            .contains("unsuitable certificate purpose"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_leaf_outside_the_domain_verifies_nowhere_with_or_without_the_root_s_constraint() {
    // Breaker of Q-365: the stolen intermediate's key signs a name outside
    // the domain. OpenSSL refuses it under the root's constraint; and the
    // matcher refuses it where the anchor does not constrain to the project
    // domain -- another project's chain, whose anchor permits its own.
    let chain = Chain::new("office.example.com", Usage::Serving);
    let forged = chain.forged(
        ExtendedKeyUsage::Server,
        &[AlternativeName::Dns(&dns("bank.example.net"))],
    );
    let refused = chain
        .verified(&forged, Usage::Serving, Subject::Any)
        .expect_err("outside");
    assert!(
        atomos_error::said(&refused).contains("permitted subtree violation"),
        "{}",
        atomos_error::said(&refused)
    );
    // The same leaf held to a domain the chain's anchor does not
    // constrain: another project's root, whose domain is the leaf's, and
    // the project domain asked of it.
    let other = Chain::new("example.net", Usage::Serving);
    let theirs = other.leaf(Usage::Serving, &["bank.example.net"]);
    let refused = verify(
        &theirs,
        std::slice::from_ref(&other.middle),
        std::slice::from_ref(&other.root),
        &Expected {
            domain: &chain.domain,
            usage: Usage::Serving,
            subject: Subject::Any,
            at: Some(NOW + 60),
        },
    )
    .expect_err("another project's");
    assert_eq!(
        atomos_error::said(&refused),
        "the leaf names bank.example.net, outside the project domain office.example.com (Q-365)"
    );
    // And an address beside a name, of either family: excluded.
    for address in ["192.0.2.7", "2001:db8::7"] {
        let forged = chain.forged(
            ExtendedKeyUsage::Server,
            &[
                AlternativeName::Dns(&dns("gw.office.example.com")),
                AlternativeName::Address(address.parse().expect("an address")),
            ],
        );
        let refused = chain
            .verified(&forged, Usage::Serving, Subject::Any)
            .expect_err("an address");
        assert!(
            atomos_error::said(&refused).contains("excluded subtree violation"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

#[test]
fn a_host_s_leaf_names_host_names_alone_never_a_common_name_an_address_or_a_uri() {
    // Breaker of decision 0346, 5: under an anchor that does not constrain
    // to the project domain (another project's chain), a leaf whose subject
    // names a host outside the domain and carries no DNS name verifies
    // neither for that host -- OpenSSL never takes the common name for one
    // -- nor for any host; nor does a leaf of an address or a URI alone.
    // Partition of a host's leaf's names: none, an address alone, a URI
    // alone, a common name alone.
    let ours = Chain::new("office.example.com", Usage::Serving);
    let other = Chain::new("example.net", Usage::Serving);
    let verified = |leaf: &Certificate, subject: Subject<'_>| {
        verify(
            leaf,
            std::slice::from_ref(&other.middle),
            std::slice::from_ref(&other.root),
            &Expected {
                domain: &ours.domain,
                usage: Usage::Serving,
                subject,
                at: Some(NOW + 60),
            },
        )
    };
    let named = other.signed(
        Some("bank.example.net"),
        ExtendedKeyUsage::Server,
        &[AlternativeName::Uri("https://example.net/")],
    );
    let refused = verified(&named, Subject::Host("bank.example.net")).expect_err("a common name");
    assert!(
        atomos_error::said(&refused).contains("hostname mismatch"),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = verified(&named, Subject::Any).expect_err("a URI alone");
    assert_eq!(
        atomos_error::said(&refused),
        "the leaf names 1 subject(s), 0 of them host names, where a host's leaf names host names \
         alone, at least one"
    );
    // Under the project's own chain too: a host's leaf of a URI beside its
    // name is no host's leaf.
    let beside = ours.forged(
        ExtendedKeyUsage::Server,
        &[
            AlternativeName::Dns(&dns("gw.office.example.com")),
            AlternativeName::Uri("spiffe://office.example.com/workload/web"),
        ],
    );
    let refused = ours
        .verified(
            &beside,
            Usage::Serving,
            Subject::Host("gw.office.example.com"),
        )
        .expect_err("a URI beside");
    assert!(
        matches!(refused, Unverified::NotHosts { names: 2, hosts: 1 }),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_uri_of_another_trust_domain_verifies_under_the_project_s_chain_for_no_verifier() {
    // Breaker of Q-365: the stolen intermediate's key signs an SVID of
    // another trust domain. The root's constraint permits URIs of the
    // project domain's host alone, so OpenSSL's own chain check -- what any
    // verifier trusting the root runs, not only this crate's -- refuses it;
    // one of the project's trust domain passes it.
    let chain = Chain::new("office.example.com", Usage::Peering);
    let held = |uri: &str| {
        let forged = chain.forged(
            ExtendedKeyUsage::ServerAndClient,
            &[AlternativeName::Uri(uri)],
        );
        certificate::verify(
            &forged,
            std::slice::from_ref(&chain.middle),
            std::slice::from_ref(&chain.root),
            &Verification {
                at: Some(NOW + 60),
                ..Verification::default()
            },
        )
    };
    let refused = held("spiffe://example.net/workload/x").expect_err("another trust domain");
    assert!(
        atomos_error::said(&refused).contains("permitted subtree violation"),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = held("spiffe://sub.office.example.com/workload/x").expect_err("below the host");
    assert!(
        atomos_error::said(&refused).contains("permitted subtree violation"),
        "{}",
        atomos_error::said(&refused)
    );
    held("spiffe://office.example.com/workload/x").expect("the project's trust domain");
}

#[test]
fn a_workload_s_leaf_verifies_for_its_one_spiffe_id_alone() {
    let chain = Chain::new("office.example.com", Usage::Peering);
    let id = SpiffeId::in_domain(&chain.domain, "workload/web").expect("an ID");
    let key = profile::key(KeyKind::probe(
        atomos_cryptography::policy::INTERNAL_CERTIFICATES.key,
    ))
    .expect("a key");
    let svid = profile::issue(
        &Profile::Workload {
            domain: &chain.domain,
            id: &id,
        },
        &key.public().expect("public"),
        Issuer::Authority(&chain.middle, &chain.middle_key),
        NOW,
        NOW + DAY,
    )
    .expect("an SVID");
    chain
        .verified(&svid, Usage::Peering, Subject::Workload(&id))
        .expect("its ID");
    let other = SpiffeId::in_domain(&chain.domain, "workload/db").expect("an ID");
    let refused = chain
        .verified(&svid, Usage::Peering, Subject::Workload(&other))
        .expect_err("another workload");
    assert_eq!(
        atomos_error::said(&refused),
        "the leaf names [\"spiffe://office.example.com/workload/web\"], where a workload's \
         names its SPIFFE ID spiffe://office.example.com/workload/db alone"
    );
    // One that names its ID and a host beside it is no workload's SVID.
    let both = chain.forged(
        ExtendedKeyUsage::ServerAndClient,
        &[
            AlternativeName::Uri(id.as_str()),
            AlternativeName::Dns(&dns("web.office.example.com")),
        ],
    );
    let refused = chain
        .verified(&both, Usage::Peering, Subject::Workload(&id))
        .expect_err("two names");
    assert!(
        matches!(refused, Unverified::Workload { .. }),
        "{}",
        atomos_error::said(&refused)
    );
    // An ID of another trust domain is no workload of the project's,
    // whatever the leaf names.
    let foreign = SpiffeId::read("spiffe://example.net/workload/web").expect("an ID");
    let refused = chain
        .verified(&svid, Usage::Peering, Subject::Workload(&foreign))
        .expect_err("another trust domain");
    assert!(
        matches!(refused, Unverified::Identity(_)),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).starts_with("the workload's SPIFFE ID: "),
        "{}",
        atomos_error::said(&refused)
    );
}

/// RFC 5280, 4.2.1.10's `dNSName` subtree, written as its specification:
/// `name` is `domain` or `domain` with labels added to its left, compared
/// without regard to ASCII case -- for host names, which hold no empty
/// label, a final dot or none.
fn specified(name: &str, domain: &str) -> bool {
    // A final dot writes the same name fully qualified.
    let name = name.strip_suffix('.').unwrap_or(name);
    let (name, domain) = (name.to_ascii_lowercase(), domain.to_ascii_lowercase());
    name == domain || name.ends_with(&format!(".{domain}"))
}

#[test]
fn the_matcher_is_the_specification_for_every_short_name_of_a_small_alphabet() {
    // Exhaustive enumeration in place of a proof (decision 0259, Q-642):
    // every text of up to five characters over the alphabet that makes up
    // every class -- a letter in both cases, a digit, a hyphen, a dot --
    // against three domains, one of each shape.
    let alphabet = ['a', 'B', '1', '-', '.'];
    let mut texts = vec![String::new()];
    let mut layer = vec![String::new()];
    for _ in 0..5 {
        layer = layer
            .iter()
            .flat_map(|text| alphabet.iter().map(move |letter| format!("{text}{letter}")))
            .collect();
        texts.extend(layer.iter().cloned());
    }
    let mut permitted = 0;
    for domain in ["a", "a.b", "b-1.a"] {
        let project = ProjectDomain::read(domain).expect("a domain");
        for text in &texts {
            let expected = HostName::read(text).is_ok() && specified(text, domain);
            assert_eq!(project.permits(text), expected, "{text:?} under {domain}");
            permitted += usize::from(expected);
        }
    }
    // The enumeration reaches both answers.
    assert!(permitted > 10, "{permitted}");
}

/// A label of a host's name.
fn label() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9]([a-zA-Z0-9-]{0,8}[a-zA-Z0-9])?"
}

/// A host's name of one to four labels, its last not of digits alone.
fn host() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(label(), 0..3),
        "[a-zA-Z][a-zA-Z0-9]{0,5}",
    )
        .prop_map(|(labels, last)| {
            let mut labels = labels;
            labels.push(last);
            labels.join(".")
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Property: a name below the domain is permitted, whatever labels
    /// are added and whatever their case; the domain's last labels
    /// without a dot before them -- a suffix of its text alone -- are not.
    #[test]
    fn a_name_below_the_domain_is_permitted_and_a_text_suffix_is_not(
        domain in host(),
        below in prop::collection::vec(label(), 1..3),
        glued in label(),
    ) {
        let project = ProjectDomain::read(&domain).expect("a domain");
        let name = format!("{}.{domain}", below.join("."));
        if name.len() <= 253 {
            prop_assert!(project.permits(&name));
            prop_assert!(project.permits(&name.to_ascii_uppercase()));
        }
        let joined = format!("{glued}{domain}");
        if joined.len() <= 253 {
            prop_assert_eq!(project.permits(&joined), specified(&joined, &domain));
        }
    }

    /// Metamorphic: the answer is the specification's for any two host
    /// names, and the same in any case.
    #[test]
    fn the_matcher_answers_as_the_specification_for_any_two_names(
        name in host(),
        domain in host(),
    ) {
        let project = ProjectDomain::read(&domain).expect("a domain");
        prop_assert_eq!(project.permits(&name), specified(&name, &domain));
        prop_assert_eq!(project.permits(&name), project.permits(&name.to_ascii_uppercase()));
    }
}

#[test]
fn the_matcher_and_openssl_s_constraint_agree_on_every_name_tried() {
    // Differential: a leaf for each name, signed by the stolen key past
    // every profile, verified by OpenSSL under the root's constraint;
    // OpenSSL's answer and the matcher's agree, name by name -- across
    // the classes: the domain, below it, beside it, a text suffix, another
    // case, a longer domain.
    let chain = Chain::new("office.example.com", Usage::Serving);
    // 64 cases, fewer than the tier's: each name is held by OpenSSL's
    // verifier to a chain of its own, where the matcher's properties stay
    // in memory.
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(64));
    let mut names: Vec<String> = [
        "office.example.com",
        "gw.office.example.com",
        "GW.Office.Example.COM",
        "a.b.c.office.example.com",
        "xoffice.example.com",
        "office.example.com.evil",
        "example.com",
        "office-example.com",
    ]
    .map(str::to_owned)
    .to_vec();
    for _ in 0..64 {
        let tree = (host(), prop::bool::ANY)
            .new_tree(&mut runner)
            .expect("a value");
        let (name, below) = tree.current();
        names.push(if below {
            format!("{name}.office.example.com")
        } else {
            name
        });
    }
    for name in &names {
        let forged = chain.forged(
            ExtendedKeyUsage::Server,
            &[AlternativeName::Dns(&dns(name))],
        );
        let openssl = certificate::verify(
            &forged,
            std::slice::from_ref(&chain.middle),
            std::slice::from_ref(&chain.root),
            &Verification {
                at: Some(NOW + 60),
                ..Verification::default()
            },
        )
        .is_ok();
        assert_eq!(chain.domain.permits(name), openssl, "{name}");
    }
}

/// The validity of every certificate [`Forger`] makes: a year around
/// [`NOW`].
const WINDOW: [&str; 4] = [
    "-not_before",
    "20261221000000Z",
    "-not_after",
    "20271221000000Z",
];

/// A root and a leaf's key the `openssl` command made in a directory of
/// their own, and the leaves it makes under them: what atomos writes
/// never, a name no `IA5String` holds among them.
struct Forger {
    directory: tempfile::TempDir,
    root: Certificate,
}

impl Forger {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let at = |name: &str| directory.path().join(name).display().to_string();
        run(&[
            &[
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-sha384",
                "-subj",
                "/CN=root",
                "-keyout",
                &at("root.key"),
                "-out",
                &at("root.pem"),
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ][..],
            &WINDOW,
        ]
        .concat());
        run(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-out",
            &at("leaf.key"),
        ]);
        run(&[
            "pkey",
            "-in",
            &at("leaf.key"),
            "-pubout",
            "-out",
            &at("leaf.pub"),
        ]);
        let root =
            Certificate::read_pem(&std::fs::read(at("root.pem")).expect("read")).expect("a root");
        Self { directory, root }
    }

    /// The path of `name` in its directory.
    fn at(&self, name: &str) -> String {
        self.directory.path().join(name).display().to_string()
    }

    /// A leaf under the root, for a handshake of either side, whose
    /// `subjectAltName` is `names`: its DER in hexadecimal, as the
    /// `openssl` command's `DER:` takes it.
    fn leaf(&self, names: &str) -> Certificate {
        let configuration = self.at("leaf.cnf");
        std::fs::write(
            &configuration,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
                 extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DER:{names}\n"
            ),
        )
        .expect("written");
        run(&[
            &[
                "x509",
                "-new",
                "-force_pubkey",
                &self.at("leaf.pub"),
                "-subj",
                "/CN=leaf",
                "-CA",
                &self.at("root.pem"),
                "-CAkey",
                &self.at("root.key"),
                "-set_serial",
                "3",
                "-extfile",
                &configuration,
                "-sha384",
                "-out",
                &self.at("leaf.pem"),
            ][..],
            &WINDOW,
        ]
        .concat());
        Certificate::read_pem(&std::fs::read(self.at("leaf.pem")).expect("read")).expect("a leaf")
    }
}

/// The `openssl` command, told `arguments`, which succeeds.
fn run(arguments: &[&str]) {
    let done = atomos_testkit::run::command("openssl")
        .args(arguments)
        .output()
        .expect("openssl runs");
    assert!(done.status.success(), "{done:?}");
}

/// Verifies: REQ-CRYPTO-291. Technique: fault injection of a leaf's DNS
/// name holding a NUL, one holding a byte past 0x7F, and a workload's URI
/// holding a NUL, each in a chain that holds otherwise -- made by the
/// `openssl` command, as atomos writes no such name. Oracle: specification
/// (RFC 5280, 4.2.1.6: a `dNSName` and a `uniformResourceIdentifier` are
/// each an `IA5String`) -- each is refused by that name's words, where
/// the same chain of a name that is text verifies.
#[test]
fn a_leaf_whose_dns_name_or_uri_no_ia5_string_holds_is_refused_by_it() {
    let forger = Forger::new();
    let domain = ProjectDomain::read("office.example.com").expect("a domain");
    let id = SpiffeId::in_domain(&domain, "workload/web").expect("an ID");
    let verified = |names: &str, usage: Usage, subject: Subject<'_>| {
        verify(
            &forger.leaf(names),
            &[],
            std::slice::from_ref(&forger.root),
            &Expected {
                domain: &domain,
                usage,
                subject,
                at: Some(NOW + 60),
            },
        )
    };
    // Each `subjectAltName` in DER, its one name: `gw\0x.office.example.com`
    // and `caf\xc3\xa9.office.example.com` as DNS names, and
    // `spiffe://office.example.com/workload/web\0x` as a URI.
    for (names, usage, subject, words) in [
        (
            "30198217677700782E6F66666963652E6578616D706C652E636F6D",
            Usage::Serving,
            Subject::Any,
            "a DNS name holding a NUL or a byte past 0x7F",
        ),
        (
            "301A8218636166C3A92E6F66666963652E6578616D706C652E636F6D",
            Usage::Serving,
            Subject::Any,
            "a DNS name holding a NUL or a byte past 0x7F",
        ),
        (
            "302C862A7370696666653A2F2F6F66666963652E6578616D706C652E636F6D2F776F726B6C6F61642F\
             7765620078",
            Usage::Peering,
            Subject::Workload(&id),
            "a URI holding a NUL or a byte past 0x7F",
        ),
    ] {
        let refused = verified(names, usage, subject).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(refused, Unverified::Chain(_)) && said.contains(words),
            "{said}"
        );
    }
    // The same, each name text: `gw.office.example.com`, and the ID.
    verified(
        "3017821567772E6F66666963652E6578616D706C652E636F6D",
        Usage::Serving,
        Subject::Any,
    )
    .expect("verified");
    verified(
        "302A86287370696666653A2F2F6F66666963652E6578616D706C652E636F6D2F776F726B6C6F61642F\
         776562",
        Usage::Peering,
        Subject::Workload(&id),
    )
    .expect("verified");
}
