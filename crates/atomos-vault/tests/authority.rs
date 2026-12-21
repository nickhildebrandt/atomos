// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134, as Q-201 changed it), held to what OpenSSL makes of
//! it: a root kept in the vault whole, a servers' intermediate issued from it
//! that verifies against it, names under the instance's domain and no others,
//! and the lifetimes Q-162 and Q-201 give them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use atomos_vault::authority::{
    Cluster, ClusterFile, INTERMEDIATE_DAYS, Issued, ROOT_DAYS, Root, TOKEN_BYTES,
};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::extension::{ExtendedKeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use secrecy::ExposeSecret as _;

const DOMAIN: &str = "office.example.com";

fn made() -> Root {
    Root::made("gateway", DOMAIN, SystemTime::now()).expect("a root")
}

#[test]
fn the_root_is_kept_whole_and_read_back_as_it_was() {
    let root = made();
    let entry = root.entry().expect("written");
    let text = String::from_utf8(entry.expose_secret().clone()).expect("text");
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
        format!("{:?}", read.servers(SystemTime::now()).expect("issued")),
    ] {
        assert!(!shown.contains("PRIVATE KEY"), "{shown}");
    }
}

#[test]
fn what_is_not_a_root_is_refused_with_what_is_wrong() {
    let (one, other) = (made(), made());
    let entry =
        String::from_utf8(one.entry().expect("written").expose_secret().clone()).expect("text");
    let other_key = String::from_utf8(other.entry().expect("written").expose_secret().clone())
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
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn two_roots_share_nothing_and_each_boot_issues_another_intermediate() {
    let (one, other) = (made(), made());
    assert_ne!(
        one.certificate().expect("one"),
        other.certificate().expect("other")
    );
    let (first, second) = (
        one.servers(SystemTime::now()).expect("issued"),
        one.servers(SystemTime::now()).expect("issued again"),
    );
    assert_ne!(first.certificate(), second.certificate());
    assert_ne!(first.key().expose_secret(), second.key().expose_secret());
}

#[test]
fn the_root_and_its_intermediate_say_when_they_begin_and_end_as_their_certificates_do() {
    // What the keyring's watch counts down to is what a client reads.
    let seconds = |time: &openssl::asn1::Asn1TimeRef| {
        let epoch = Asn1Time::from_unix(0).expect("1970");
        let since = epoch.diff(time).expect("a lifetime");
        i64::from(since.days) * 86_400 + i64::from(since.secs)
    };
    let read = |pem: &str| X509::from_pem(pem.as_bytes()).expect("a certificate");
    let ends = |pem: &str| seconds(read(pem).not_after());
    let begins = |pem: &str| seconds(read(pem).not_before());
    let root = made();
    let root_ends = root.ends().expect("its end");
    assert_eq!(
        root_ends,
        ends(&root.certificate().expect("its certificate"))
    );
    let now = SystemTime::now();
    let servers = root.servers(now).expect("issued");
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
        .server(&["gw.office.example.com"], now)
        .expect("issued");
    assert_eq!(server.begins(), begins(server.certificate()));
    assert_eq!(server.begins(), issued_at - 3600);
    // One issued in the root's last hundred days ends with it.
    let near_its_end = SystemTime::now()
        + Duration::from_secs(u64::try_from((ROOT_DAYS - 100) * 86_400).expect("positive"));
    assert_eq!(
        root.servers(near_its_end).expect("issued").ends(),
        root_ends
    );
    // Written as a certificate's times are, for the journal.
    assert_eq!(
        atomos_vault::authority::written(2_118_132_000),
        "Feb 13 10:00:00 2037 GMT"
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

/// What `openssl` says, and whether it was content.
fn openssl(arguments: &[&str], files: &[&Path]) -> (bool, String) {
    let out = Command::new("openssl")
        .args(arguments)
        .args(files)
        .output()
        .expect("openssl is installed; the mechanism stage checks for it");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A server's leaf for `name`, signed by the intermediate `by`, as the keyring
/// issues one: its name as the name it serves.
fn leaf(by: &Issued, name: &str) -> String {
    let issuing = PKey::private_key_from_pem(by.key().expose_secret().as_bytes())
        .expect("the intermediate's key");
    let issuer = X509::from_pem(by.certificate().as_bytes()).expect("its certificate");
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256"))
            .expect("a key"),
    )
    .expect("a key");
    let mut subject = X509NameBuilder::new().expect("a name");
    subject
        .append_entry_by_nid(Nid::COMMONNAME, name)
        .expect("a name");
    let subject = subject.build();
    let mut builder = X509Builder::new().expect("a builder");
    builder.set_version(2).expect("v3");
    builder.set_subject_name(&subject).expect("named");
    builder
        .set_issuer_name(issuer.subject_name())
        .expect("issued");
    builder.set_pubkey(&key).expect("its key");
    let (before, after) = (
        Asn1Time::days_from_now(0).expect("now"),
        Asn1Time::days_from_now(30).expect("later"),
    );
    builder.set_not_before(&before).expect("from");
    builder.set_not_after(&after).expect("until");
    let names = SubjectAlternativeName::new()
        .dns(name)
        .build(&builder.x509v3_context(Some(&issuer), None))
        .expect("a name");
    builder.append_extension(names).expect("named");
    builder
        .append_extension(
            ExtendedKeyUsage::new()
                .server_auth()
                .build()
                .expect("a purpose"),
        )
        .expect("for it");
    builder
        .sign(&issuing, MessageDigest::sha384())
        .expect("signed");
    String::from_utf8(builder.build().to_pem().expect("PEM")).expect("text")
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_verifies_the_servers_against_the_root_read_back_from_the_vault() {
    // What the keyring does at boot: the root read from its entry, the
    // servers' intermediate issued from it.
    let root = Root::read(made().entry().expect("written").expose_secret()).expect("read");
    let servers = root.servers(SystemTime::now()).expect("issued");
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
            String::from_utf8(root.entry().expect("written").expose_secret().clone())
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

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_holds_the_servers_to_the_domain() {
    let root = made();
    let servers = root.servers(SystemTime::now()).expect("issued");
    let scratch = Scratch::new("names");
    let root_file = scratch.file("root.pem", &root.certificate().expect("its certificate"));
    let by = scratch.file("servers.pem", servers.certificate());
    let verify = |file: &str, name: &str| {
        let leaf = scratch.file(file, &leaf(&servers, name));
        openssl(
            &["verify", "-purpose", "sslserver", "-CAfile"],
            &[&root_file, Path::new("-untrusted"), &by, &leaf],
        )
    };
    let (ok, said) = verify("ours.pem", "grafana.office.example.com");
    assert!(ok, "a name under the domain: {said}");
    let (ok, said) = verify("theirs.pem", "bank.example.net");
    assert!(
        !ok && said.contains("permitted subtree violation"),
        "{said}"
    );
}

#[test]
fn a_server_s_certificate_is_its_chain_and_ends_with_its_intermediate() {
    // Q-263: what the keyring gives chrony to serve NTS with -- the leaf and
    // the intermediate after it, issued anew at every start.
    let servers = made().servers(SystemTime::now()).expect("issued");
    let server = servers
        .server(
            &["gw.office.example.com", "gw.lan.office.example.com"],
            SystemTime::now(),
        )
        .expect("issued");
    assert_eq!(server.certificate().matches("BEGIN CERTIFICATE").count(), 2);
    assert!(server.certificate().ends_with(servers.certificate()));
    assert_eq!(server.ends(), servers.ends());
    assert!(server.key().expose_secret().contains("BEGIN PRIVATE KEY"));
    let nobody = servers.server(&[], SystemTime::now()).expect_err("no name");
    assert!(
        nobody.to_string().contains("names no server"),
        "{}",
        atomos_journal::said(&nobody)
    );
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_verifies_a_server_for_each_of_its_names_and_none_outside_the_domain() {
    let root = made();
    let servers = root.servers(SystemTime::now()).expect("issued");
    let scratch = Scratch::new("server");
    let root_file = scratch.file("root.pem", &root.certificate().expect("its certificate"));
    let names = ["gw.office.example.com", "gw.lan.office.example.com"];
    let server = servers.server(&names, SystemTime::now()).expect("issued");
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
    // And outside the domain the root holds it to, refused.
    let outside = servers
        .server(&["gw.example.net"], SystemTime::now())
        .expect("issued: the intermediate signs, the verifier refuses");
    let (outside_leaf, _) = outside.certificate().split_at(
        outside
            .certificate()
            .find("-----END CERTIFICATE-----")
            .expect("one")
            + 26,
    );
    let outside_leaf = scratch.file("outside.pem", outside_leaf);
    let (ok, said) = openssl(
        &["verify", "-purpose", "sslserver", "-CAfile"],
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

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_reads_the_lifetimes_q_162_and_q_201_give() {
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
    good_for(
        "root",
        &root.certificate().expect("its certificate"),
        ROOT_DAYS,
    );
    good_for(
        "servers",
        root.servers(SystemTime::now())
            .expect("issued")
            .certificate(),
        INTERMEDIATE_DAYS,
    );
    // An intermediate never outlives its root: one made ten years less a
    // hundred days ago ends in a hundred days, and so does what it issues.
    let made_long_ago = SystemTime::now()
        - Duration::from_secs(u64::try_from((ROOT_DAYS - 100) * day).expect("positive"));
    let old = Root::made("gateway", DOMAIN, made_long_ago).expect("an old root");
    good_for(
        "servers of an old root",
        old.servers(SystemTime::now())
            .expect("issued")
            .certificate(),
        100,
    );
}

/// A router pair's own authority (decision 0128), made as `atomos` makes it
/// for the pair `gw`: a root of its own.
fn pair_authority() -> Root {
    Root::made("gateway pair gw", DOMAIN, SystemTime::now()).expect("a root")
}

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
        nobody.to_string().contains("names no server"),
        "{}",
        atomos_journal::said(&nobody)
    );
}

#[test]
fn a_client_s_certificate_is_its_chain_and_ends_with_the_clients_intermediate() {
    // Roadmap M7.5: what a machine shows the receiver its journal is
    // shipped to -- the leaf for its name and the clients' intermediate
    // after it, which is not the servers'.
    let root = made();
    let clients = root.clients(SystemTime::now()).expect("issued");
    let servers = root.servers(SystemTime::now()).expect("issued");
    let client = clients
        .client("gw.office.example.com", SystemTime::now())
        .expect("issued");
    assert_eq!(client.certificate().matches("BEGIN CERTIFICATE").count(), 2);
    assert!(client.certificate().ends_with(clients.certificate()));
    assert_ne!(clients.certificate(), servers.certificate());
    assert_eq!(client.ends(), clients.ends());
    assert!(client.key().expose_secret().contains("BEGIN PRIVATE KEY"));
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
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
    let servers = project.servers(SystemTime::now()).expect("issued");
    let server = servers
        .server(&["gw-a.lan.office.example.com"], SystemTime::now())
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
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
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
        .servers_lasting(SystemTime::now(), 3 * 24 * 60 * 60)
        .expect("issued");
    let client = root
        .clients(SystemTime::now())
        .expect("issued")
        .client("gw.office.example.com", SystemTime::now())
        .expect("issued");
    // The leaf first, its intermediate after it: the leaf's end.
    let chain = format!("{}{}", lasting.certificate(), client.certificate());
    assert_eq!(
        atomos_vault::authority::ends_of(chain.as_bytes()).expect("read"),
        lasting.ends()
    );
    assert_eq!(
        atomos_vault::authority::ends_of(client.certificate().as_bytes()).expect("read"),
        client.ends()
    );
    let refused = atomos_vault::authority::ends_of(b"not a certificate\n").expect_err("refused");
    assert!(
        refused
            .to_string()
            .starts_with("the internal CA: reading a certificate: "),
        "{}",
        atomos_journal::said(&refused)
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
    String::from_utf8(cluster.entry().expose_secret().clone()).expect("text")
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

#[test]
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
        let certificate = X509::from_pem(held(&made, file).as_bytes()).expect("a certificate");
        let public = certificate.public_key().expect("its key");
        assert!(
            certificate.verify(&public).expect("verified"),
            "self-signed"
        );
        assert_eq!(
            public.ec_key().expect("EC").group().curve_name(),
            Some(Nid::SECP384R1)
        );
        assert_eq!(
            certificate.signature_algorithm().object().nid(),
            Nid::ECDSA_WITH_SHA384
        );
        let subject = certificate
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .expect("named")
            .data()
            .as_slice()
            .to_vec();
        let subject = String::from_utf8(subject).expect("text");
        assert_eq!(subject, format!("atomos office {name}"));
        let ends = atomos_vault::authority::ends_of(held(&made, file).as_bytes()).expect("read");
        assert_eq!(ends, since - 60 * 60 + ROOT_DAYS * 24 * 60 * 60);
        keys.push(public.public_key_to_der().expect("DER"));
    }
    // The service accounts' key in SEC 1's form, the one the API server
    // reads an EC key's public half from.
    let written = held(&made, ClusterFile::ServiceKey);
    assert!(
        written.starts_with("-----BEGIN EC PRIVATE KEY-----\n"),
        "{}",
        written.lines().next().unwrap_or_default()
    );
    let service = PKey::private_key_from_pem(written.as_bytes()).expect("a key");
    keys.push(service.public_key_to_der().expect("DER"));
    let mut distinct = keys.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), keys.len(), "no two share a key");
    for file in ClusterFile::ALL.into_iter().filter(|file| !file.secret()) {
        assert_eq!(
            atomos_vault::authority::ends_of(held(&made, file).as_bytes()).expect("read"),
            since - 60 * 60 + ROOT_DAYS * 24 * 60 * 60,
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
    assert_eq!(
        atomos_vault::authority::cluster_entry("office"),
        "k3s_office"
    );
}

#[test]
fn what_is_not_a_cluster_s_authorities_is_refused_with_what_is_wrong() {
    let made = cluster();
    let entry = entry_of(&made);
    let other = cluster();
    let p256 = String::from_utf8(
        PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256"))
                .expect("a key"),
        )
        .expect("a key")
        .private_key_to_pem_pkcs8()
        .expect("PEM"),
    )
    .expect("text");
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
            replaced(&entry, ClusterFile::ServiceKey, &p256).into_bytes(),
            "service.key is no P-384 key",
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

/// An intermediate the internal CA issued: a certificate not signed by its
/// own key.
fn made_root_s_intermediate() -> String {
    made()
        .servers(SystemTime::now())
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
        atomos_journal::said(&refused)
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
    let digest = openssl::sha::sha256(made.servers().as_bytes());
    assert_eq!(hash, hex::encode(digest));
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
        atomos_journal::said(&refused)
    );
}
