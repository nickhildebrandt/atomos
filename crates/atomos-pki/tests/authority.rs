// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134, as Q-485 keeps it), held to what OpenSSL makes of
//! it: a root kept in the administrators' vault whole, a machine's issuing
//! intermediate issued from it that verifies against it and is read back as
//! an intermediate alone, names under the instance's domain and no others,
//! and the lifetimes Q-162 and the policy give them.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_cryptography::certificate::{
    self, AlternativeName, Certificate, ExtendedKeyUsage, Issuer, Request, Role, Serial,
    Verification,
};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_cryptography::policy::INTERNAL_CERTIFICATES;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_pki::authority::{Cluster, ClusterFile, Issued, PairAuthority, Root, TOKEN_BYTES};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::profile::{self, BACKDATING, Usage};

/// How many days a root lives at the most: the policy's (Q-162, Q-201).
const ROOT_DAYS: i64 = INTERNAL_CERTIFICATES.root_days;

/// How many days a cluster's user certificate lives: an intermediate's, the
/// policy's.
const INTERMEDIATE_DAYS: i64 = INTERNAL_CERTIFICATES.intermediate_days;

/// How many days a machine's issuing intermediate lives: the policy's
/// (Q-485, the monthly update rhythm).
const ISSUING_DAYS: i64 = INTERNAL_CERTIFICATES.issuing_days;

const DOMAIN: &str = "office.example.com";

/// The program a cluster's user certificate is issued for in these tests.
const PROGRAM: atomos_namespace::ReverseDomainName = atomos_namespace::name!("KubernetesTest");

fn made() -> Root {
    Root::made("gateway", DOMAIN, SystemTime::now()).expect("a root")
}

/// Verifies: REQ-VAULT-139. Technique: partition. Oracle: relation.
#[test]
fn a_pair_s_authority_is_a_root_that_reads_back_as_one() {
    // Verifies: decision 0128 (a router pair's authority, a root of its
    // own): made, written as the vault keeps it and read back.
    // Technique: specification-based (oracle: its entry's domain line and
    // its certificate, which is not the project's root's).
    let pair =
        PairAuthority::made("gateway", "edge", DOMAIN, SystemTime::now()).expect("a pair's root");
    let entry = pair.entry().expect("written");
    assert!(
        entry
            .expose_secret()
            .starts_with(format!("domain {DOMAIN}\n-----BEGIN CERTIFICATE-----\n").as_bytes()),
        "the domain, then the certificate"
    );
    let read = PairAuthority::read(entry.expose_secret()).expect("read");
    // Nothing printed of its key: its domain alone.
    let shown = format!("{read:?}");
    assert!(
        shown.starts_with("PairAuthority { domain: ") && !shown.contains("PRIVATE KEY"),
        "{shown}"
    );
    let certificate = pair.certificate().expect("its certificate");
    assert_eq!(read.certificate().expect("read back"), certificate);
    assert_ne!(certificate, made().certificate().expect("another root's"));
}

#[test]
fn the_root_is_kept_whole_and_read_back_as_it_was() {
    let root = made();
    let entry = root.entry().expect("written");
    let text = String::from_utf8(entry.expose_secret().to_vec()).expect("text");
    assert!(text.starts_with(&format!("domain {DOMAIN}\n-----BEGIN CERTIFICATE-----\n")));
    assert!(text.contains("-----BEGIN PRIVATE KEY-----\n"), "PKCS #8");
    let read = Root::read(entry.expose_secret()).expect("read");
    assert_eq!(read.domain(), DOMAIN);
    assert_eq!(
        read.certificate().expect("its certificate"),
        root.certificate().expect("its certificate")
    );
    // Nothing printed of either key.
    for shown in [
        format!("{root:?}"),
        format!("{:?}", read.issuing(SystemTime::now()).expect("issued")),
    ] {
        assert!(!shown.contains("PRIVATE KEY"), "{shown}");
    }
}

/// Verifies: REQ-VAULT-139. Technique: partition. Oracle: specification.
#[test]
fn what_is_not_a_root_is_refused_with_what_is_wrong() {
    let (one, other) = (made(), made());
    let entry =
        String::from_utf8(one.entry().expect("written").expose_secret().to_vec()).expect("text");
    let other_key = String::from_utf8(other.entry().expect("written").expose_secret().to_vec())
        .expect("text")
        .split_once("-----BEGIN PRIVATE KEY-----")
        .map(|(_, key)| format!("-----BEGIN PRIVATE KEY-----{key}"))
        .expect("a key");
    let with_another_key = format!(
        "{}{other_key}",
        entry
            .split_once("-----BEGIN PRIVATE KEY-----")
            .map(|(head, _)| head)
            .expect("a head")
    );
    for (what, bytes, says) in [
        ("not text", vec![0xff, 0xfe], "not text"),
        (
            "one line",
            b"domain office.example.com".to_vec(),
            "one line",
        ),
        (
            "no domain",
            entry.replacen("domain ", "realm ", 1).into_bytes(),
            "names no domain",
        ),
        (
            "a domain refused",
            entry
                .replacen("domain office.example.com", "domain office..example.com", 1)
                .into_bytes(),
            "its first line names \"office..example.com\", no domain: ",
        ),
        (
            "no key",
            entry
                .split_once("-----BEGIN PRIVATE KEY-----")
                .map(|(head, _)| head.as_bytes().to_vec())
                .expect("a head"),
            "the root's key",
        ),
        (
            "another root's key",
            with_another_key.into_bytes(),
            "not its certificate's",
        ),
    ] {
        let error = Root::read(&bytes).expect_err(what);
        assert!(
            error.to_string().contains(says),
            "{what}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-VAULT-139, C-TECHNOLOGIES-1. Technique: boundary -- no input,
/// one byte, a line and no more -- and partition, each field written
/// twice. Oracle: specification -- the entry is the
/// domain, one certificate and its key, as `Root::entry` writes them,
/// whatever follows the key.
#[test]
fn a_root_entry_holding_a_field_twice_or_more_than_its_fields_is_refused() {
    let entry =
        String::from_utf8(made().entry().expect("written").expose_secret().to_vec()).expect("text");
    let (head, key) = entry
        .split_once("-----BEGIN PRIVATE KEY-----")
        .map(|(head, key)| (head, format!("-----BEGIN PRIVATE KEY-----{key}")))
        .expect("a key");
    let (domain, certificate) = head.split_once('\n').expect("the domain's line");
    for (what, bytes, says) in [
        ("nothing", String::new(), "it is one line"),
        ("one byte", "d".to_owned(), "it is one line"),
        (
            "a line alone",
            "\n".to_owned(),
            "its first line names no domain",
        ),
        (
            "the domain twice",
            format!("{domain}\n{entry}"),
            "it is not one domain, one certificate and its key",
        ),
        (
            "the certificate twice",
            format!("{domain}\n{certificate}{certificate}{key}"),
            "it is not one domain, one certificate and its key",
        ),
        (
            "the key twice",
            format!("{entry}{key}"),
            "it is not one domain, one certificate and its key",
        ),
    ] {
        let error = Root::read(bytes.as_bytes()).expect_err(what);
        assert_eq!(
            error.to_string(),
            format!("the internal CA: reading the root from the vault: {says}"),
            "{what}"
        );
    }
    for whole in [entry.clone(), format!("{entry}\n")] {
        assert_eq!(
            Root::read(whole.as_bytes())
                .map(|read| read.domain().to_owned())
                .ok(),
            Some(DOMAIN.to_owned())
        );
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-VAULT-139, C-TECHNOLOGIES-1. Technique: property. Oracle:
    /// round trip -- a root made for any domain is kept, read back and
    /// written again as the same entry.
    #[test]
    fn a_root_kept_is_read_back_and_written_again_as_it_was(
        domain in "[a-z]{1,12}(\\.[a-z]{1,12}){0,2}",
    ) {
        let root = Root::made("gateway", &domain, SystemTime::now()).expect("a root");
        let entry = root.entry().expect("written");
        let read = Root::read(entry.expose_secret()).expect("read");
        proptest::prop_assert_eq!(read.domain(), domain.as_str());
        let again = read.entry().expect("written again");
        proptest::prop_assert_eq!(again.expose_secret(), entry.expose_secret());
    }
}

/// Verifies: REQ-VAULT-139. Technique: partition. Oracle: specification.
#[test]
fn a_machine_s_intermediate_is_read_back_as_one_and_never_as_a_root() {
    // Technique: equivalence classes over what an entry holds -- the
    // intermediate a build wrote, and the root's own entry -- each read as
    // the other. Oracle: the certificate a key signed itself is a root
    // (RFC 5280 section 6.1: the trust anchor), any other an intermediate.
    let root = made();
    let now = SystemTime::now();
    let issuing = root.issuing(now).expect("issued");
    let read = Issued::read(issuing.entry().expose_secret()).expect("an intermediate");
    assert_eq!(read.certificate(), issuing.certificate());
    assert_eq!(read.key().expose_secret(), issuing.key().expose_secret());
    assert_eq!(
        (read.begins(), read.ends()),
        (issuing.begins(), issuing.ends())
    );
    // What it reads back issues a server, whose chain ends with it.
    let server = read
        .server(&["gw.office.example.com"], now, i64::MAX)
        .expect("issued");
    assert!(server.certificate().ends_with(issuing.certificate()));
    // The root's entry is no intermediate, and an intermediate's no root.
    let refused = Issued::read(root.entry().expect("written").expose_secret()).expect_err("a root");
    assert!(
        atomos_error::said(&refused).contains("a root, never an intermediate"),
        "{}",
        atomos_error::said(&refused)
    );
    // Issued by its root, and by no other made under the same name.
    let root_certificate = root.certificate().expect("its certificate");
    assert!(
        atomos_pki::authority::issued_by(
            issuing.certificate().as_bytes(),
            root_certificate.as_bytes()
        )
        .expect("read")
    );
    assert!(
        !atomos_pki::authority::issued_by(
            issuing.certificate().as_bytes(),
            made().certificate().expect("another's").as_bytes()
        )
        .expect("read")
    );
    let refused = Root::read(issuing.entry().expose_secret()).expect_err("an intermediate");
    assert!(
        atomos_error::said(&refused).contains("an intermediate, never a root"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn two_roots_share_nothing_and_each_issuing_is_another_intermediate() {
    let (one, other) = (made(), made());
    assert_ne!(
        one.certificate().expect("one"),
        other.certificate().expect("other")
    );
    let (first, second) = (
        one.issuing(SystemTime::now()).expect("issued"),
        one.issuing(SystemTime::now()).expect("issued again"),
    );
    assert_ne!(first.certificate(), second.certificate());
    assert_ne!(first.key().expose_secret(), second.key().expose_secret());
}

/// Verifies: REQ-VAULT-143, REQ-VAULT-146. Technique: partition. Oracle: specification.
#[test]
fn the_root_and_its_intermediate_say_when_they_begin_and_end_as_their_certificates_do() {
    // What the keyring's watch counts down to is what a client reads.
    let read = |pem: &str| Certificate::read_pem(pem.as_bytes()).expect("a certificate");
    let ends = |pem: &str| read(pem).not_after().expect("its end");
    let begins = |pem: &str| read(pem).not_before().expect("its beginning");
    let root = made();
    let root_ends = root.ends().expect("its end");
    assert_eq!(
        root_ends,
        ends(&root.certificate().expect("its certificate"))
    );
    let now = SystemTime::now();
    let servers = root.issuing(now).expect("issued");
    assert_eq!(servers.ends(), ends(servers.certificate()));
    assert!(servers.ends() < root_ends);
    // Each begins an hour before the clock it was issued by: what a clock
    // set back past it since finds not yet valid.
    let issued_at = i64::try_from(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("in range");
    assert_eq!(servers.begins(), begins(servers.certificate()));
    assert_eq!(servers.begins(), issued_at - 3600);
    let server = servers
        .server(&["gw.office.example.com"], now, i64::MAX)
        .expect("issued");
    assert_eq!(server.begins(), begins(server.certificate()));
    assert_eq!(server.begins(), issued_at - 3600);
    // One issued in the root's last fifty days ends with it.
    let near_its_end = SystemTime::UNIX_EPOCH
        + Duration::from_secs(u64::try_from(root_ends - 50 * 86_400).expect("positive"));
    assert_eq!(
        root.issuing(near_its_end).expect("issued").ends(),
        root_ends
    );
    // Written as a certificate's times are, for the journal.
    assert_eq!(
        atomos_pki::authority::written(2_118_132_000),
        "Feb 13 10:00:00 2037 GMT"
    );
    // And a moment no certificate can hold, in seconds.
    assert_eq!(
        atomos_pki::authority::written(i64::MAX),
        format!("{} seconds after 1970", i64::MAX)
    );
}

// --- what OpenSSL makes of it ----------------------------------------------

/// A directory of its own, gone again afterwards.
struct Scratch(tempfile::TempDir);

impl Scratch {
    fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-authority-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a scratch directory"),
        )
    }

    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.path().join(name);
        std::fs::write(&path, contents).expect("written");
        path
    }
}

/// What `openssl` says, and whether it was content: Debian's OpenSSL, the
/// library and its command as an image installs them, pinned (decision
/// 0077) -- what the machines that are handed the certificates verify them
/// with.
fn openssl(arguments: &[&str], files: &[&Path]) -> (bool, String) {
    let out = atomos_testkit::run::pinned("openssl")
        .args(arguments)
        .args(files)
        .output()
        .expect("unshare runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A server's leaf for `name`, signed by the intermediate `by` -- as a
/// keyring would issue one, but under no name the intermediate itself chose:
/// its name as the name it serves -- and `address` beside it, where one is
/// given, as whoever holds the intermediate's key could sign it -- valid
/// from `from`, in seconds since 1970, which the test verifies it at.
///
/// The moment is the test's to name, never the verifier's own: the leaf
/// would begin at `clock_gettime(2)`'s second, and a verifier asking
/// `time(2)` -- OpenSSL's, and the `openssl` command's -- is told the
/// coarse clock's, a tick behind it just after a second turns (40,172 of
/// 17.2 million reads on atomos-build, 2026-12-24, up to 4.0 ms past the
/// second): the leaf had not yet begun.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn leaf(by: &Issued, name: &str, address: Option<&str>, from: i64) -> String {
    let issuing =
        PrivateKey::read_pem(by.key().expose_secret().as_bytes()).expect("the intermediate's key");
    let issuer = Certificate::read_pem(by.certificate().as_bytes()).expect("its certificate");
    let key = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let request = Request {
        subject: Some(name),
        serial: Serial::Random,
        from,
        until: from + 30 * 86_400,
        role: Role::Leaf,
        usage: Some(ExtendedKeyUsage::Server),
        names: &address.map_or_else(
            || vec![AlternativeName::Dns(name)],
            |address| {
                vec![
                    AlternativeName::Dns(name),
                    AlternativeName::Address(address.parse().expect("an address")),
                ]
            },
        ),
        permitted: None,
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "a breaker: the leaf a stolen intermediate's key signs, past every profile (decision 0346)"
    )]
    certificate::issue(
        &request,
        &key.public().expect("its public half"),
        Issuer::Authority(&issuer, &issuing),
    )
    .and_then(|issued| issued.pem())
    .expect("issued")
}

/// Verifies: REQ-VAULT-139, REQ-VAULT-140. Technique: partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned openssl, and the mechanism stage runs it"]
fn openssl_verifies_the_servers_against_the_root_read_back_from_the_vault() {
    // What a build does: the root read from its compartment, the machine's
    // issuing intermediate issued from it.
    let root = Root::read(made().entry().expect("written").expose_secret()).expect("read");
    let servers = root.issuing(SystemTime::now()).expect("issued");
    let scratch = Scratch::new("chain");
    let root_file = scratch.file("root.pem", &root.certificate().expect("its certificate"));
    let intermediate = scratch.file("servers.pem", servers.certificate());
    let (ok, said) = openssl(&["verify", "-CAfile"], &[&root_file, &intermediate]);
    assert!(ok, "{said}");
    // P-384 and SHA-384 throughout (Q-202), each key its certificate's.
    for (name, certificate, key) in [
        (
            "root",
            root.certificate().expect("its certificate"),
            String::from_utf8(root.entry().expect("written").expose_secret().to_vec())
                .expect("text"),
        ),
        (
            "servers",
            servers.certificate().to_owned(),
            servers.key().expose_secret().to_owned(),
        ),
    ] {
        let certificate = scratch.file(&format!("{name}.crt"), &certificate);
        let (_, text) = openssl(&["x509", "-noout", "-text", "-in"], &[&certificate]);
        assert!(text.contains("ASN1 OID: secp384r1"), "{name}: {text}");
        assert!(
            text.contains("Signature Algorithm: ecdsa-with-SHA384"),
            "{name}: {text}"
        );
        let key = scratch.file(&format!("{name}.key"), &key);
        let (_, of_certificate) = openssl(&["x509", "-noout", "-pubkey", "-in"], &[&certificate]);
        let (_, of_key) = openssl(&["pkey", "-pubout", "-in"], &[&key]);
        assert_eq!(of_certificate, of_key, "{name}");
    }
    let (_, text) = openssl(&["x509", "-noout", "-subject", "-in"], &[&intermediate]);
    assert!(text.contains("atomos gateway servers"), "{text}");
}

/// Verifies: REQ-VAULT-141. Technique: partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned openssl, and the mechanism stage runs it"]
fn openssl_holds_the_servers_to_the_domain() {
    let root = made();
    let now = SystemTime::now();
    let at = since_1970(now);
    let servers = root.issuing(now).expect("issued");
    let scratch = Scratch::new("names");
    let root_file = scratch.file("root.pem", &root.certificate().expect("its certificate"));
    let by = scratch.file("servers.pem", servers.certificate());
    let verify = |file: &str, name: &str, address: Option<&str>| {
        let leaf = scratch.file(file, &leaf(&servers, name, address, at));
        openssl(
            &[
                "verify",
                "-attime",
                &at.to_string(),
                "-purpose",
                "sslserver",
                "-CAfile",
            ],
            &[&root_file, Path::new("-untrusted"), &by, &leaf],
        )
    };
    let (ok, said) = verify("ours.pem", "grafana.office.example.com", None);
    assert!(ok, "a name under the domain: {said}");
    let (ok, said) = verify("theirs.pem", "bank.example.net", None);
    assert!(
        !ok && said.contains("permitted subtree violation"),
        "{said}"
    );
    // A name under the domain with an address beside it, of either family:
    // every address is excluded.
    for (file, address) in [("v4.pem", "192.0.2.7"), ("v6.pem", "2001:db8::7")] {
        let (ok, said) = verify(file, "telemetry.office.example.com", Some(address));
        assert!(
            !ok && said.contains("excluded subtree violation"),
            "{address}: {said}"
        );
    }
}

/// Verifies: REQ-VAULT-141. Technique: partition. Oracle: specification (Q-365 as the
/// coordinator ruled it, 2026-12-23).
#[test]
fn an_intermediate_issues_for_its_own_usage_alone_and_a_root_for_a_domain_alone() {
    // Requirement: decision 0346 -- a leaf is signed by its usage's
    // intermediate; Q-365 -- the root's domain is a host's name.
    let root = made();
    let now = SystemTime::now();
    let servers = root.issuing(now).expect("issued");
    let refused = servers
        .client("gw.office.example.com", now)
        .expect_err("a client's leaf of the servers' intermediate");
    assert!(
        atomos_error::said(&refused).ends_with(
            "a machine's certificate for clients is signed by the intermediate for clients alone"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = Root::made("gateway", "office..example.com", now).expect_err("no domain");
    assert!(
        atomos_error::said(&refused).contains("\"office..example.com\" is no domain: "),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_leaf_asked_for_an_address_is_refused_wherever_it_names_it() {
    // A leaf's names: names under the domain alone, so
    // an address of either family, first or after a name, of a server, a
    // pair's member or a client -- refused, naming the address.
    let root = made();
    let now = SystemTime::now();
    let (servers, clients) = (
        root.issuing(now).expect("issued"),
        root.clients(now).expect("issued"),
    );
    let peers = pair_authority().peers_lasting(now, 86_400).expect("issued");
    for address in ["192.0.2.7", "2001:db8::7"] {
        for refused in [
            servers.server(&[address], now, i64::MAX),
            servers.server(&["telemetry.office.example.com", address], now, i64::MAX),
            peers.peer(&["gw-a.lan.office.example.com", address], now),
            clients.client(address, now),
        ] {
            let refused = refused.expect_err("an address");
            assert!(
                refused.to_string().contains(&format!(
                    "{address} is an address, which the project's CA certifies for nobody"
                )),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }
    // Names alone are certified, each a dNSName.
    let server = servers
        .server(&["telemetry.office.example.com"], now, i64::MAX)
        .expect("issued");
    let leaf = Certificate::read_pem(server.certificate().as_bytes()).expect("the leaf");
    assert_eq!(
        leaf.dns_names().expect("its names"),
        ["telemetry.office.example.com"]
    );
}

#[test]
fn a_root_alone_is_one_certificate_that_signed_itself_within_its_lifetime() {
    // Equivalence partitioning of what an operator names as the authority
    // a receiver outside the domain is taken by (decision 0122, item 7):
    // a root, the oracle RFC 5280's self-issued, self-signed anchor -- and
    // boundary values of its lifetime, the clock a second inside either end
    // and a day past it.
    use atomos_pki::authority::a_root_alone;

    let now = SystemTime::now();
    let root = made();
    let pem = root.certificate().expect("its certificate");
    assert!(a_root_alone(&pem, now).is_ok());
    let refused = |pem: &str, at: SystemTime| {
        let error = a_root_alone(pem, at).expect_err("refused");
        atomos_error::said(&error)
    };
    let servers = root.issuing(now).expect("issued");
    let server = servers
        .server(&["logs.office.example.com"], now, i64::MAX)
        .expect("issued");
    let (leaf, _) = server.certificate().split_at(
        server
            .certificate()
            .find("-----END CERTIFICATE-----")
            .expect("one")
            + 26,
    );
    for (pem, why) in [
        (servers.certificate().to_owned(), "it did not sign itself"),
        (leaf.to_owned(), "it did not sign itself"),
        (format!("{pem}{pem}"), "it holds 2 PEM block(s)"),
        (
            format!("{pem}{}", servers.key().expose_secret()),
            "it holds 2 PEM block(s)",
        ),
        (String::new(), "it holds 0 PEM block(s)"),
    ] {
        let said = refused(&pem, now);
        assert!(said.contains(why), "{why}: {said}");
    }
    let begins = Certificate::read_pem(pem.as_bytes())
        .and_then(|root| root.not_before())
        .expect("its beginning");
    let ends = Certificate::read_pem(pem.as_bytes())
        .and_then(|root| root.not_after())
        .expect("its end");
    assert!(refused(&pem, moment(begins - DAY)).contains("it has not begun"));
    assert!(a_root_alone(&pem, moment(begins + 1)).is_ok());
    assert!(a_root_alone(&pem, moment(ends - 1)).is_ok());
    assert!(refused(&pem, moment(ends + DAY)).contains("it has ended"));
    // Both ends belong to its lifetime (RFC 5280 section 4.1.2.5: valid
    // from notBefore through notAfter); a second past the end does not.
    assert!(a_root_alone(&pem, moment(begins)).is_ok());
    assert!(a_root_alone(&pem, moment(ends)).is_ok());
    assert!(refused(&pem, moment(ends + 1)).contains("it has ended"));
    assert!(refused(&pem, moment(begins - 1)).contains("it has not begun"));
}

/// Verifies: REQ-VAULT-139. Technique: equivalence partitioning over the
/// three purposes a leaf is issued for. Oracle: the error's specification
/// -- a leaf asked without a name, or for an address, is refused saying
/// what was being issued, the server's, the pair member's or the
/// client's.
#[test]
fn a_leaf_refused_says_what_it_was_being_issued_as() {
    let now = SystemTime::now();
    let root = made();
    let said = |error: atomos_pki::authority::Error| atomos_error::said(&error);
    assert_eq!(
        said(
            root.issuing(now)
                .expect("issued")
                .server(&[], now, DAY)
                .expect_err("no name")
        ),
        "the internal CA: issuing a server's certificate: a machine's certificate names no one"
    );
    assert_eq!(
        said(
            pair_authority()
                .peers_lasting(now, DAY)
                .expect("issued")
                .peer(&[], now)
                .expect_err("no name")
        ),
        "the internal CA: issuing a pair member's certificate: a machine's certificate names no one"
    );
    assert!(
        said(
            root.clients(now)
                .expect("issued")
                .client("192.0.2.7", now)
                .expect_err("an address")
        )
        .starts_with("the internal CA: issuing a client's certificate: 192.0.2.7 is an address")
    );
}

/// Verifies: REQ-VAULT-139, REQ-VAULT-143, REQ-VAULT-146. Technique: equivalence
/// partitioning over the three intermediates, and a boundary of an
/// intermediate's life asked for: a week, well inside the root's. Oracle:
/// the certificates as OpenSSL reads them -- each intermediate named after
/// the root's instance and its group, `servers`, `peers` or `clients`,
/// and lasting from an hour before its issue for the policy's days, or as
/// long as was asked.
#[test]
fn each_intermediate_is_named_for_its_group_and_lasts_as_long_as_asked() {
    let now = SystemTime::now();
    let root = made();
    let named = |issued: &Issued| {
        Certificate::read_pem(issued.certificate().as_bytes())
            .expect("a certificate")
            .subject_common_name()
            .expect("a name")
    };
    assert_eq!(
        named(&root.issuing(now).expect("issued")),
        "atomos gateway servers"
    );
    assert_eq!(
        named(&root.clients(now).expect("issued")),
        "atomos gateway clients"
    );
    let week = 7 * DAY;
    let peers = pair_authority().peers_lasting(now, week).expect("issued");
    assert_eq!(named(&peers), "atomos gateway pair gw peers");
    // The clients' intermediate lasts a year: well inside the root's ten.
    let clients = root.clients(now).expect("issued");
    assert_eq!(clients.begins(), since_1970(now) - 3600);
    assert_eq!(clients.ends(), clients.begins() + INTERMEDIATE_DAYS * DAY);
    // A machine's issuing intermediate lasts the policy's days for it.
    let issuing = root.issuing(now).expect("issued");
    assert_eq!(issuing.begins(), since_1970(now) - 3600);
    assert_eq!(issuing.ends(), issuing.begins() + ISSUING_DAYS * DAY);
    assert_eq!(peers.begins(), since_1970(now) - 3600);
    assert_eq!(peers.ends(), peers.begins() + week);
    assert_eq!(
        Certificate::read_pem(peers.certificate().as_bytes())
            .and_then(|certificate| certificate.not_after())
            .expect("its end"),
        peers.begins() + week
    );
}

/// Verifies: REQ-VAULT-42. Technique: example-based. Oracle: the
/// requirement -- a type that holds a key prints its name and nothing of
/// the key: a root its domain, an intermediate its certificate and usage.
#[test]
fn a_root_and_an_intermediate_show_what_they_may_and_never_their_keys() {
    let root = made();
    assert_eq!(
        format!("{root:?}"),
        format!(
            "Root {{ domain: {:?}, .. }}",
            ProjectDomain::read(DOMAIN).expect("a domain")
        )
    );
    let servers = root.issuing(SystemTime::now()).expect("issued");
    let shown = format!("{servers:?}");
    assert_eq!(
        shown,
        format!(
            "Issued {{ certificate: {:?}, usage: {:?}, .. }}",
            servers.certificate(),
            Usage::Serving
        )
    );
    assert!(!shown.contains("PRIVATE KEY"), "{shown}");
    assert!(
        servers
            .certificate()
            .starts_with("-----BEGIN CERTIFICATE-----\n")
    );
}

/// A day, in seconds.
const DAY: i64 = 86_400;

/// `moment` in seconds since 1970, as certificates count it.
fn since_1970(moment: SystemTime) -> i64 {
    i64::try_from(
        moment
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("in range")
}

/// The moment `seconds` after 1970.
fn moment(seconds: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(
            u64::try_from(seconds).expect("after 1970"),
        ))
        .expect("a moment")
}

/// Verifies: REQ-VAULT-141. Technique: partition. Oracle: reference (OpenSSL's own verifier).
#[test]
fn an_address_an_intermediate_s_key_signs_verifies_nowhere() {
    // Breaker of the constraint (RFC 5280, 4.2.1.10): whoever takes an
    // intermediate's key from a machine signs a leaf for a name under the
    // domain and an address beside it -- refused against the root as an
    // excluded subtree, of either family, where the same leaf without the
    // address verifies -- at the second it was issued from, which the test
    // names; a second before it, where `time(2)` can still be (`leaf`), it
    // has not yet begun.
    let root = made();
    let now = SystemTime::now();
    let at = since_1970(now);
    let servers = root.issuing(now).expect("issued");
    let anchor = Certificate::read_pem(root.certificate().expect("its certificate").as_bytes())
        .expect("the root");
    let intermediate =
        Certificate::read_pem(servers.certificate().as_bytes()).expect("the intermediate");
    let verified_at = |address: Option<&str>, moment: i64| {
        let leaf = Certificate::read_pem(
            leaf(&servers, "telemetry.office.example.com", address, at).as_bytes(),
        )
        .expect("the leaf");
        certificate::verify(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&anchor),
            &Verification {
                at: Some(moment),
                ..Verification::default()
            },
        )
    };
    verified_at(None, at).expect("a name alone verifies");
    assert_eq!(
        verified_at(None, at - 1)
            .expect_err("a second early")
            .to_string(),
        "certificate is not yet valid (at depth 0 of the chain)"
    );
    for address in ["192.0.2.7", "2001:db8::7"] {
        let said = verified_at(Some(address), at)
            .expect_err("an address")
            .to_string();
        assert!(
            said.starts_with("excluded subtree violation"),
            "{address}: {said}"
        );
    }
}

/// Verifies: REQ-VAULT-149. Technique: partition. Oracle: specification.
#[test]
fn a_server_s_certificate_is_its_chain_and_ends_with_its_intermediate() {
    // Q-263: what the keyring gives the time server to serve NTS with -- the
    // leaf and the machine's intermediate after it, the leaf issued anew at
    // every start.
    let servers = made().issuing(SystemTime::now()).expect("issued");
    let server = servers
        .server(
            &["gw.office.example.com", "gw.lan.office.example.com"],
            SystemTime::now(),
            i64::MAX,
        )
        .expect("issued");
    assert_eq!(server.certificate().matches("BEGIN CERTIFICATE").count(), 2);
    assert!(server.certificate().ends_with(servers.certificate()));
    assert_eq!(server.ends(), servers.ends());
    assert!(server.key().expose_secret().contains("BEGIN PRIVATE KEY"));
    let nobody = servers
        .server(&[], SystemTime::now(), i64::MAX)
        .expect_err("no name");
    assert!(
        nobody.to_string().contains("names no one"),
        "{}",
        atomos_error::said(&nobody)
    );
}

/// Verifies: REQ-VAULT-149, REQ-VAULT-141. Technique: partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned openssl, and the mechanism stage runs it"]
fn openssl_verifies_a_server_for_each_of_its_names_and_none_outside_the_domain() {
    let root = made();
    let servers = root.issuing(SystemTime::now()).expect("issued");
    let scratch = Scratch::new("server");
    let root_file = scratch.file("root.pem", &root.certificate().expect("its certificate"));
    let names = ["gw.office.example.com", "gw.lan.office.example.com"];
    let server = servers
        .server(&names, SystemTime::now(), i64::MAX)
        .expect("issued");
    let chain = scratch.file("chain.pem", server.certificate());
    let (leaf, intermediate) = server.certificate().split_at(
        server
            .certificate()
            .find("-----END CERTIFICATE-----")
            .expect("one")
            + 26,
    );
    let leaf = scratch.file("leaf.pem", leaf);
    let intermediate = scratch.file("intermediate.pem", intermediate);
    for name in names {
        let (ok, said) = openssl(
            &[
                "verify",
                "-purpose",
                "sslserver",
                "-verify_hostname",
                name,
                "-CAfile",
            ],
            &[&root_file, Path::new("-untrusted"), &intermediate, &leaf],
        );
        assert!(ok, "{name}: {said}");
    }
    let (ok, said) = openssl(
        &[
            "verify",
            "-verify_hostname",
            "elsewhere.office.example.com",
            "-CAfile",
        ],
        &[&root_file, Path::new("-untrusted"), &intermediate, &leaf],
    );
    assert!(!ok && said.contains("hostname mismatch"), "{said}");
    // A leaf, not an authority: nothing below it verifies.
    let (_, text) = openssl(&["x509", "-noout", "-text", "-in"], &[&chain]);
    assert!(text.contains("CA:FALSE"), "{text}");
    assert!(text.contains("Digital Signature"), "{text}");
    assert!(text.contains("TLS Web Server Authentication"), "{text}");
    // And outside the domain the root holds it to: the vault issues none,
    // and the one the intermediate's key signs past the profile the
    // verifier refuses.
    let refused = servers
        .server(&["gw.example.net"], SystemTime::now(), i64::MAX)
        .expect_err("outside the domain");
    assert!(
        atomos_error::said(&refused).contains("gw.example.net is outside the project domain"),
        "{}",
        atomos_error::said(&refused)
    );
    let at = since_1970(SystemTime::now());
    let outside_leaf = scratch.file(
        "outside.pem",
        &self::leaf(&servers, "gw.example.net", None, at),
    );
    let (ok, said) = openssl(
        &[
            "verify",
            "-attime",
            &at.to_string(),
            "-purpose",
            "sslserver",
            "-CAfile",
        ],
        &[
            &root_file,
            Path::new("-untrusted"),
            &intermediate,
            &outside_leaf,
        ],
    );
    assert!(
        !ok && said.contains("permitted subtree violation"),
        "{said}"
    );
}

/// Verifies: REQ-VAULT-143. Technique: boundary. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned openssl, and the mechanism stage runs it"]
fn openssl_reads_the_lifetimes_q_162_and_the_policy_give() {
    let day = 86_400;
    let scratch = Scratch::new("lifetimes");
    // `-checkend n` succeeds when the certificate is still good n seconds
    // from now.
    let good_for = |name: &str, certificate: &str, days: i64| {
        let file = scratch.file(&format!("{name}.pem"), certificate);
        let check = |seconds: i64| {
            openssl(
                &["x509", "-noout", "-checkend", &seconds.to_string(), "-in"],
                &[&file],
            )
            .0
        };
        assert!(check((days - 1) * day), "{name} is good for {days} days");
        assert!(!check((days + 1) * day), "{name} is good for no longer");
    };
    let root = made();
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("in range");
    // Ten years, or to the policy's last day where that comes sooner.
    good_for(
        "root",
        &root.certificate().expect("its certificate"),
        (atomos_pki::profile::root_until(now - 3600) - now) / day,
    );
    good_for(
        "servers",
        root.issuing(SystemTime::now())
            .expect("issued")
            .certificate(),
        ISSUING_DAYS,
    );
    // An intermediate never outlives its root: one made ten years less
    // fifty days ago ends in fifty days, and so does what it issues.
    let made_long_ago = SystemTime::now()
        - Duration::from_secs(u64::try_from((ROOT_DAYS - 50) * day).expect("positive"));
    let old = Root::made("gateway", DOMAIN, made_long_ago).expect("an old root");
    good_for(
        "servers of an old root",
        old.issuing(SystemTime::now())
            .expect("issued")
            .certificate(),
        50,
    );
}

/// A router pair's own authority (decision 0128), made as `atomos` makes it
/// for the pair `gw`: a root of its own.
fn pair_authority() -> PairAuthority {
    PairAuthority::made("gateway", "gw", DOMAIN, SystemTime::now()).expect("a root")
}

/// Verifies: REQ-VAULT-150. Technique: partition. Oracle: specification.
#[test]
fn a_pair_member_s_certificate_is_its_chain_from_the_peers_intermediate() {
    let peers = pair_authority()
        .peers_lasting(SystemTime::now(), 86_400)
        .expect("issued");
    let member = peers
        .peer(&["gw-a.lan.office.example.com"], SystemTime::now())
        .expect("issued");
    assert_eq!(member.certificate().matches("BEGIN CERTIFICATE").count(), 2);
    assert!(member.certificate().ends_with(peers.certificate()));
    assert_eq!(member.ends(), peers.ends());
    assert!(member.key().expose_secret().contains("BEGIN PRIVATE KEY"));
    let nobody = peers.peer(&[], SystemTime::now()).expect_err("no name");
    assert!(
        nobody.to_string().contains("names no one"),
        "{}",
        atomos_error::said(&nobody)
    );
}

#[test]
fn a_client_s_certificate_is_its_chain_and_ends_with_the_clients_intermediate() {
    // Roadmap M7.5: what a machine shows the receiver its journal is
    // shipped to -- the leaf for its name and the clients' intermediate
    // after it, which is not the servers'.
    let root = made();
    let clients = root.clients(SystemTime::now()).expect("issued");
    let servers = root.issuing(SystemTime::now()).expect("issued");
    let client = clients
        .client("gw.office.example.com", SystemTime::now())
        .expect("issued");
    assert_eq!(client.certificate().matches("BEGIN CERTIFICATE").count(), 2);
    assert!(client.certificate().ends_with(clients.certificate()));
    assert_ne!(clients.certificate(), servers.certificate());
    assert_eq!(client.ends(), clients.ends());
    assert!(client.key().expose_secret().contains("BEGIN PRIVATE KEY"));
}

/// Verifies: REQ-VAULT-150. Technique: partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned openssl, and the mechanism stage runs it"]
fn openssl_verifies_a_pair_member_as_client_and_server_against_its_pair_alone() {
    // Kea's HA hook checks no name of its partner's (decision 0128): what it
    // accepts is whatever chains to the trust anchor it is given. So a
    // member's certificate verifies, for both ends of a connection, against
    // its pair's authority -- and a server's of the project's own CA,
    // however good, does not.
    let authority = pair_authority();
    let peers = authority
        .peers_lasting(SystemTime::now(), 86_400)
        .expect("issued");
    let member = peers
        .peer(&["gw-a.lan.office.example.com"], SystemTime::now())
        .expect("issued");
    let scratch = Scratch::new("pair");
    let anchor = scratch.file(
        "pair.pem",
        &authority.certificate().expect("its certificate"),
    );
    let split = |chain: &str| {
        let end = chain.find("-----END CERTIFICATE-----").expect("one") + 26;
        (chain[..end].to_owned(), chain[end..].to_owned())
    };
    let (leaf, intermediate) = split(member.certificate());
    let leaf = scratch.file("member.pem", &leaf);
    let intermediate = scratch.file("peers.pem", &intermediate);
    for purpose in ["sslclient", "sslserver"] {
        let (ok, said) = openssl(
            &["verify", "-purpose", purpose, "-CAfile"],
            &[&anchor, Path::new("-untrusted"), &intermediate, &leaf],
        );
        assert!(ok, "{purpose}: {said}");
    }
    let (_, text) = openssl(&["x509", "-noout", "-text", "-in"], &[&leaf]);
    assert!(text.contains("TLS Web Server Authentication"), "{text}");
    assert!(text.contains("TLS Web Client Authentication"), "{text}");
    assert!(text.contains("CA:FALSE"), "{text}");
    let (_, text) = openssl(&["x509", "-noout", "-subject", "-in"], &[&intermediate]);
    assert!(text.contains("atomos gateway pair gw peers"), "{text}");
    // The project's own servers' chain: refused by the pair's anchor.
    let project = made();
    let servers = project.issuing(SystemTime::now()).expect("issued");
    let server = servers
        .server(
            &["gw-a.lan.office.example.com"],
            SystemTime::now(),
            i64::MAX,
        )
        .expect("issued");
    let (stranger, by) = split(server.certificate());
    let stranger = scratch.file("stranger.pem", &stranger);
    let by = scratch.file("servers.pem", &by);
    let (ok, said) = openssl(
        &["verify", "-purpose", "sslclient", "-CAfile"],
        &[&anchor, Path::new("-untrusted"), &by, &stranger],
    );
    assert!(
        !ok && said.contains("unable to get local issuer certificate"),
        "{said}"
    );
    // Nor is a server's of the project's CA a client: it names no such use.
    let root = scratch.file("root.pem", &project.certificate().expect("its certificate"));
    let (ok, said) = openssl(
        &["verify", "-purpose", "sslclient", "-CAfile"],
        &[&root, Path::new("-untrusted"), &by, &stranger],
    );
    assert!(
        !ok && said.contains("unsuitable certificate purpose"),
        "{said}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned openssl, and the mechanism stage runs it"]
fn openssl_verifies_a_client_for_its_purpose_and_not_for_a_server_s() {
    let root = made();
    let clients = root.clients(SystemTime::now()).expect("issued");
    let client = clients
        .client("gw.office.example.com", SystemTime::now())
        .expect("issued");
    let scratch = Scratch::new("client");
    let root_file = scratch.file("root.pem", &root.certificate().expect("its certificate"));
    let by = scratch.file("clients.pem", clients.certificate());
    let (leaf, _) = client
        .certificate()
        .split_once("-----END CERTIFICATE-----\n")
        .expect("a leaf first");
    let leaf = scratch.file("leaf.pem", &format!("{leaf}-----END CERTIFICATE-----\n"));
    let verify = |purpose: &str| {
        openssl(
            &["verify", "-purpose", purpose, "-CAfile"],
            &[&root_file, Path::new("-untrusted"), &by, &leaf],
        )
    };
    let (ok, said) = verify("sslclient");
    assert!(ok, "a client of the domain: {said}");
    let (ok, said) = verify("sslserver");
    assert!(
        !ok && said.contains("unsuitable certificate purpose"),
        "{said}"
    );
    let (_, text) = openssl(&["x509", "-noout", "-subject", "-in"], &[&by]);
    assert!(text.contains("atomos gateway clients"), "{text}");
}

#[test]
fn a_certificate_s_end_is_read_from_the_first_of_its_chain() {
    // Roadmap M7.5: what a build reads of a machine's certificate beside
    // the project's keys, to issue it again before it ends.
    let root = made();
    let lasting = root
        .issuing(SystemTime::now())
        .expect("issued")
        .server(
            &["gw.office.example.com"],
            SystemTime::now(),
            3 * 24 * 60 * 60,
        )
        .expect("issued");
    let client = root
        .clients(SystemTime::now())
        .expect("issued")
        .client("gw.office.example.com", SystemTime::now())
        .expect("issued");
    // The leaf first, its intermediate after it: the leaf's end.
    let chain = format!("{}{}", lasting.certificate(), client.certificate());
    assert_eq!(
        atomos_pki::authority::ends_of(chain.as_bytes()).expect("read"),
        lasting.ends()
    );
    assert_eq!(
        atomos_pki::authority::ends_of(client.certificate().as_bytes()).expect("read"),
        client.ends()
    );
    let refused = atomos_pki::authority::ends_of(b"not a certificate\n").expect_err("refused");
    assert!(
        refused
            .to_string()
            .starts_with("the internal CA: reading a certificate: "),
        "{}",
        atomos_error::said(&refused)
    );
}

// A site's cluster's authorities (roadmap M5.1, decision 0148): five roots of
// the cluster's own and the service accounts' key, kept in the vault as one
// entry and written where k3s finds them.

fn cluster() -> Cluster {
    Cluster::made("office", SystemTime::now()).expect("the authorities")
}

/// The entry, as text.
fn entry_of(cluster: &Cluster) -> String {
    String::from_utf8(cluster.entry().expose_secret().to_vec()).expect("text")
}

/// The entry with the contents of `file` replaced by `contents`.
fn replaced(entry: &str, file: ClusterFile, contents: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in entry.split_inclusive('\n') {
        if let Some(word) = line.strip_prefix("file ") {
            skipping = word.trim_end() == file.word();
            out.push_str(line);
            if skipping {
                out.push_str(contents);
            }
            continue;
        }
        if !skipping {
            out.push_str(line);
        }
    }
    out
}

/// What `file` holds in `cluster`.
fn held(cluster: &Cluster, file: ClusterFile) -> String {
    cluster
        .files()
        .find(|(held, _)| *held == file)
        .map(|(_, contents)| contents.expose_secret().to_owned())
        .expect("every file is held")
}

#[test]
fn a_cluster_s_authorities_are_every_file_k3s_takes_kept_whole_and_read_back() {
    let made = cluster();
    let words: Vec<&str> = made.files().map(|(file, _)| file.word()).collect();
    assert_eq!(
        words,
        [
            "server-ca.crt",
            "server-ca.key",
            "client-ca.crt",
            "client-ca.key",
            "request-header-ca.crt",
            "request-header-ca.key",
            "etcd/peer-ca.crt",
            "etcd/peer-ca.key",
            "etcd/server-ca.crt",
            "etcd/server-ca.key",
            "service.key",
        ]
    );
    let entry = entry_of(&made);
    let token = made.token().expose_secret();
    assert!(entry.starts_with(&format!(
        "token {token}\nfile server-ca.crt\n-----BEGIN CERTIFICATE-----\n"
    )));
    let read = Cluster::read(entry.as_bytes()).expect("read");
    assert_eq!(entry_of(&read), entry, "read back as it was written");
    assert_eq!(read.servers(), held(&made, ClusterFile::ServerCertificate));
    for (file, contents) in made.files() {
        let key = contents.expose_secret().contains("PRIVATE KEY");
        assert_eq!(file.secret(), key, "{}", file.word());
    }
    // Nothing printed of any key.
    assert!(!format!("{made:?}").contains("PRIVATE KEY"));
    assert!(!format!("{made:?}").contains(token));
    assert_eq!(format!("{made:?}"), "Cluster { .. }");
}

/// Verifies: REQ-KUBERNETES-7. Technique: partition -- the clients'
/// authority against the servers'. Oracle: OpenSSL's verification of the
/// chain, and RFC 5280's validity. A user of the cluster's API server is
/// issued a client certificate of the clients' authority alone, named as
/// the user, with a key of its own (decision 0389).
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn a_user_s_certificate_is_the_clients_authority_s_for_a_year_named_as_the_user() {
    let now = SystemTime::now();
    let made = Cluster::made("office", now).expect("made");
    let since = i64::try_from(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("seconds");
    let user = made.user(PROGRAM, now).expect("issued");
    let pem = user.expose_secret();
    let leaf = Certificate::read_pem(pem.as_bytes()).expect("the certificate first");
    let key = PrivateKey::read_pem(pem.as_bytes()).expect("its key after it");
    assert!(leaf.certifies(&key), "the key is the certificate's");
    assert_eq!(
        leaf.subject_common_name().as_deref(),
        Some("de.ts13.atomos.KubernetesTest")
    );
    let clients = Certificate::read_pem(held(&made, ClusterFile::ClientCertificate).as_bytes())
        .expect("the clients' authority");
    let servers = Certificate::read_pem(held(&made, ClusterFile::ServerCertificate).as_bytes())
        .expect("the servers' authority");
    let client = Verification {
        usage: Some(ExtendedKeyUsage::Client),
        ..Verification::default()
    };
    certificate::verify(&leaf, &[], &[clients], &client).expect("the clients' authority's");
    assert!(certificate::verify(&leaf, &[], &[servers], &client).is_err());
    assert_eq!(
        atomos_pki::authority::ends_of(pem.as_bytes()).expect("read"),
        since - 60 * 60 + INTERMEDIATE_DAYS * 24 * 60 * 60
    );
    // Each issue a key of its own.
    let again = made.user(PROGRAM, now).expect("issued");
    let other = PrivateKey::read_pem(again.expose_secret().as_bytes()).expect("a key");
    assert!(!leaf.certifies(&other));
}

/// Verifies: REQ-KUBERNETES-7. Technique: partition -- a program's name
/// within atomos's namespace, and a name a standard defines. Oracle:
/// specification (decision 0319: every name atomos coins is built from its
/// one namespace, which no user Kubernetes or k3s binds a role to is named
/// within).
#[test]
fn a_user_s_certificate_is_issued_for_a_program_of_atomos_s_alone() {
    let now = SystemTime::now();
    let made = Cluster::made("office", now).expect("made");
    assert!(made.user(PROGRAM, now).is_ok());
    let standard = atomos_namespace::ReverseDomainName::standard(
        atomos_namespace::Standard::Varlink,
        "org.varlink.service",
    );
    assert_eq!(
        made.user(standard, now).expect_err("refused").to_string(),
        "the internal CA: issuing a user's certificate of the cluster's: org.varlink.service is a \
         standard's name: a user of the cluster's is a program of atomos's, named within \
         de.ts13.atomos"
    );
}

#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn each_authority_is_a_root_of_its_own_over_p_384_for_ten_years_named_for_its_cluster() {
    let now = SystemTime::now();
    let made = Cluster::made("office", now).expect("made");
    let since = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let since = i64::try_from(since).expect("seconds");
    let mut keys = Vec::new();
    for (file, name) in [
        (ClusterFile::ServerCertificate, "server-ca"),
        (ClusterFile::ClientCertificate, "client-ca"),
        (ClusterFile::RequestHeaderCertificate, "request-header-ca"),
        (ClusterFile::EtcdPeerCertificate, "etcd-peer-ca"),
        (ClusterFile::EtcdServerCertificate, "etcd-server-ca"),
    ] {
        let certificate =
            Certificate::read_pem(held(&made, file).as_bytes()).expect("a certificate");
        assert!(certificate.signed_itself().expect("checked"), "self-signed");
        let public = certificate.public_key().expect("its key");
        // A P-384 key, which signs over SHA-384 (atomos_cryptography's
        // `issue`, decision 0074).
        assert_eq!(public.kind(), Some(Kind::EcdsaP384));
        assert_eq!(
            certificate.subject_common_name().as_deref(),
            Some(format!("atomos office {name}").as_str())
        );
        let ends = atomos_pki::authority::ends_of(held(&made, file).as_bytes()).expect("read");
        assert_eq!(ends, profile::root_until(since - BACKDATING));
        keys.push(public.der().expect("DER"));
    }
    // The service accounts' key in SEC 1's form, the one the API server
    // reads an EC key's public half from.
    let written = held(&made, ClusterFile::ServiceKey);
    assert!(
        written.starts_with("-----BEGIN EC PRIVATE KEY-----\n"),
        "{}",
        written.lines().next().unwrap_or_default()
    );
    let service = PrivateKey::read_pem(written.as_bytes()).expect("a key");
    assert_eq!(service.kind(), Some(Kind::EcdsaP384));
    keys.push(service.public().expect("public").der().expect("DER"));
    let mut distinct = keys.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), keys.len(), "no two share a key");
    for file in ClusterFile::ALL.into_iter().filter(|file| !file.secret()) {
        assert_eq!(
            atomos_pki::authority::ends_of(held(&made, file).as_bytes()).expect("read"),
            profile::root_until(since - BACKDATING),
            "{}",
            file.word()
        );
    }
    // Another cluster's are others altogether.
    let other = cluster();
    for file in ClusterFile::ALL {
        assert_ne!(held(&made, file), held(&other, file), "{}", file.word());
    }
}

#[test]
fn the_entry_is_named_for_the_site() {
    assert_eq!(atomos_pki::authority::cluster_entry("office"), "k3s_office");
}

#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn what_is_not_a_cluster_s_authorities_is_refused_with_what_is_wrong() {
    let made = cluster();
    let entry = entry_of(&made);
    let other = cluster();
    // A key of another kind than P-384.
    let ed25519 = PrivateKey::made(KeyKind::probe(Kind::Ed25519))
        .expect("a key")
        .pem()
        .expect("PEM")
        .expose_secret()
        .to_owned();
    let intermediate = made_root_s_intermediate();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (vec![0xff, 0xfe], "it is not text"),
        (
            entry.replacen("token ", "secret ", 1).into_bytes(),
            "it does not begin with a token in k3s's secure form",
        ),
        (
            b"token K10".to_vec(),
            "it does not begin with a token in k3s's secure form",
        ),
        (
            entry.replacen("::server:", "::agent:", 1).into_bytes(),
            "it does not begin with a token in k3s's secure form",
        ),
        (
            entry.replacen("K10", "K10A", 1).into_bytes(),
            "it does not begin with a token in k3s's secure form",
        ),
        (
            {
                let (token, rest) = entry.split_once('\n').expect("a first line");
                format!("{token}\n-----BEGIN CERTIFICATE-----\n{rest}").into_bytes()
            },
            "no file follows its token",
        ),
        (
            {
                let theirs = entry_of(&other);
                let (token, _) = theirs.split_once('\n').expect("a first line");
                let (_, rest) = entry.split_once('\n').expect("a first line");
                format!("{token}\n{rest}").into_bytes()
            },
            "its token names the hash of another servers' authority",
        ),
        (
            format!("{entry}file ca.crt\n").into_bytes(),
            "\"ca.crt\" is no file k3s takes",
        ),
        (
            format!("{entry}file service.key\n").into_bytes(),
            "service.key is in it twice",
        ),
        (
            replaced(&entry, ClusterFile::ServiceKey, "")
                .replace("file service.key\n", "")
                .into_bytes(),
            "service.key is not in it",
        ),
        (
            replaced(
                &entry,
                ClusterFile::ClientCertificate,
                "not a certificate\n",
            )
            .into_bytes(),
            "client-ca.crt is no certificate",
        ),
        (
            replaced(&entry, ClusterFile::EtcdPeerCertificate, &intermediate).into_bytes(),
            "etcd/peer-ca.crt is not signed by its own key",
        ),
        (
            replaced(&entry, ClusterFile::EtcdServerKey, "not a key\n").into_bytes(),
            "etcd/server-ca.key is no key",
        ),
        (
            replaced(&entry, ClusterFile::ServiceKey, &ed25519).into_bytes(),
            "service.key is no key of the algorithm a cluster's keys are",
        ),
        (
            replaced(
                &entry,
                ClusterFile::ServerKey,
                &held(&other, ClusterFile::ServerKey),
            )
            .into_bytes(),
            "server-ca.key is not its certificate's key",
        ),
    ];
    for (bytes, why) in cases {
        let refused = Cluster::read(&bytes).expect_err(why);
        assert_eq!(
            refused.to_string(),
            format!("the internal CA: reading a cluster's authorities from the vault: {why}"),
        );
    }
}

/// Verifies: REQ-VAULT-139. Technique: boundary value of the token's
/// password, a hexadecimal digit short with its hash whole. Oracle: k3s's
/// secure form -- `K10`, the 64 digits of the hash, `::server:` and the
/// password's digits, each part held to its own length.
#[test]
fn a_token_whose_password_is_a_digit_short_is_refused_though_its_hash_is_whole() {
    let entry = entry_of(shared_cluster());
    let (token, rest) = entry.split_once('\n').expect("a first line");
    let short = format!("{}\n{rest}", token.split_at(token.len() - 1).0);
    let refused = Cluster::read(short.as_bytes()).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "the internal CA: reading a cluster's authorities from the vault: it does not begin \
         with a token in k3s's secure form"
    );
}

/// An intermediate the internal CA issued: a certificate not signed by its
/// own key.
fn made_root_s_intermediate() -> String {
    made()
        .issuing(SystemTime::now())
        .expect("issued")
        .certificate()
        .to_owned()
}

#[test]
fn a_key_whose_certificate_is_unreadable_is_refused_at_the_certificate() {
    // The certificate's file is checked before its key's: the entry names
    // the certificate, never the key, as what is wrong.
    let made = cluster();
    let entry = replaced(
        &entry_of(&made),
        ClusterFile::ServerCertificate,
        "not a certificate\n",
    );
    let refused = Cluster::read(entry.as_bytes()).expect_err("refused");
    assert!(
        refused
            .to_string()
            .ends_with("server-ca.crt is no certificate"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn the_token_names_the_hash_of_the_servers_authority_and_a_fresh_password() {
    let made = cluster();
    let token = made.token().expose_secret();
    let (hash, password) = token
        .strip_prefix("K10")
        .and_then(|rest| rest.split_once("::server:"))
        .expect("k3s's secure form");
    let digest = atomos_cryptography::digest::shared(
        atomos_cryptography::digest::Shared::K3sJoinToken,
        made.servers().as_bytes(),
    );
    assert_eq!(hash, atomos_hexadecimal::encode(digest));
    assert_eq!(password.len(), 2 * TOKEN_BYTES);
    assert!(
        password
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    let read = Cluster::read(made.entry().expose_secret()).expect("read");
    assert_eq!(read.token().expose_secret(), token, "kept as it was made");
    assert_ne!(
        cluster().token().expose_secret(),
        token,
        "each a password of its own"
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn whatever_order_the_files_are_in_they_are_read_back_in_k3s_s(
        order in proptest::strategy::Strategy::prop_shuffle(
            proptest::strategy::Just((0..11_usize).collect::<Vec<_>>())
        )
    ) {
        let made = shared_cluster();
        let blocks: Vec<String> = made
            .files()
            .map(|(file, contents)| format!("file {}\n{}", file.word(), contents.expose_secret()))
            .collect();
        let shuffled: String = std::iter::once(format!("token {}\n", made.token().expose_secret()))
            .chain(order.iter().map(|index| blocks[*index].clone()))
            .collect();
        let read = Cluster::read(shuffled.as_bytes()).expect("read");
        proptest::prop_assert_eq!(entry_of(&read), entry_of(made));
    }

    #[test]
    fn no_bytes_make_the_reading_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
        let _ = Cluster::read(&bytes);
    }
}

/// One cluster's authorities, made once for the property tests' many cases.
fn shared_cluster() -> &'static Cluster {
    static MADE: std::sync::OnceLock<Cluster> = std::sync::OnceLock::new();
    MADE.get_or_init(cluster)
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_reads_each_cluster_authority_as_a_root_for_certificates_alone() {
    let made = cluster();
    let scratch = Scratch::new("cluster");
    for (certificate, key) in [
        (ClusterFile::ServerCertificate, ClusterFile::ServerKey),
        (ClusterFile::ClientCertificate, ClusterFile::ClientKey),
        (
            ClusterFile::RequestHeaderCertificate,
            ClusterFile::RequestHeaderKey,
        ),
        (ClusterFile::EtcdPeerCertificate, ClusterFile::EtcdPeerKey),
        (
            ClusterFile::EtcdServerCertificate,
            ClusterFile::EtcdServerKey,
        ),
    ] {
        let certificate_file = scratch.file(
            &certificate.word().replace('/', "-"),
            &held(&made, certificate),
        );
        let key_file = scratch.file(&key.word().replace('/', "-"), &held(&made, key));
        let (ok, said) = openssl(
            &["verify", "-CAfile"],
            &[&certificate_file, &certificate_file],
        );
        assert!(ok, "{said}");
        let (_, text) = openssl(&["x509", "-noout", "-text", "-in"], &[&certificate_file]);
        assert!(text.contains("CA:TRUE, pathlen:0"), "{text}");
        assert!(
            text.contains("Digital Signature, Certificate Sign, CRL Sign"),
            "{text}"
        );
        assert!(text.contains("ASN1 OID: secp384r1"), "{text}");
        assert!(!text.contains("Name Constraints"), "{text}");
        let (_, of_certificate) =
            openssl(&["x509", "-noout", "-pubkey", "-in"], &[&certificate_file]);
        let (_, of_key) = openssl(&["pkey", "-pubout", "-in"], &[&key_file]);
        assert_eq!(of_certificate, of_key, "{}", key.word());
    }
    let service = scratch.file("service.key", &held(&made, ClusterFile::ServiceKey));
    let (ok, text) = openssl(&["pkey", "-noout", "-text", "-in"], &[&service]);
    assert!(ok && text.contains("NIST CURVE: P-384"), "{text}");
}

#[test]
fn a_key_read_before_a_certificate_that_is_none_has_no_certificate_beside_it() {
    // The key first, as a hand could write the entry, and its certificate
    // after it no certificate at all: the key is refused for the missing
    // certificate, never taken unchecked.
    let made = cluster();
    let whole = entry_of(&made);
    let token = whole.split_inclusive('\n').next().expect("its token");
    let mut entry = token.to_owned();
    for (file, contents) in [
        (ClusterFile::ServerKey, held(&made, ClusterFile::ServerKey)),
        (
            ClusterFile::ServerCertificate,
            "not a certificate\n".to_owned(),
        ),
    ] {
        entry.extend(["file ", file.word(), "\n", &contents]);
    }
    for file in ClusterFile::ALL.into_iter().filter(|file| {
        !matches!(
            file,
            ClusterFile::ServerKey | ClusterFile::ServerCertificate
        )
    }) {
        entry.extend(["file ", file.word(), "\n", &held(&made, file)]);
    }
    let refused = Cluster::read(entry.as_bytes()).expect_err("refused");
    assert!(
        refused
            .to_string()
            .ends_with("server-ca.key has no certificate beside it"),
        "{}",
        atomos_error::said(&refused)
    );
}
