// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134, as Q-201 changed it), held to what OpenSSL makes of
//! it: a root kept in the vault whole, a servers' intermediate issued from it
//! that verifies against it, names under the instance's domain and no others,
//! and the lifetimes Q-162 and Q-201 give them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use atomos_vault::authority::{INTERMEDIATE_DAYS, Issued, ROOT_DAYS, Root};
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
        let error = Root::read(&bytes).expect_err(what).to_string();
        assert!(error.contains(says), "{what}: {error}");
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
fn the_root_and_its_intermediate_say_when_they_end_as_their_certificates_do() {
    // What the keyring's watch counts down to is what a client reads.
    let ends = |pem: &str| {
        let certificate = X509::from_pem(pem.as_bytes()).expect("a certificate");
        let epoch = Asn1Time::from_unix(0).expect("1970");
        let since = epoch.diff(certificate.not_after()).expect("a lifetime");
        i64::from(since.days) * 86_400 + i64::from(since.secs)
    };
    let root = made();
    let root_ends = root.ends().expect("its end");
    assert_eq!(
        root_ends,
        ends(&root.certificate().expect("its certificate"))
    );
    let servers = root.servers(SystemTime::now()).expect("issued");
    assert_eq!(servers.ends(), ends(servers.certificate()));
    assert!(servers.ends() < root_ends);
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
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("atomos-authority-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("a scratch directory");
        Self(path)
    }

    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, contents).expect("written");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

/// A server's leaf for `name`, signed by the intermediate `by`, as Caddy
/// signs one: its name as the name it serves.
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
    assert!(nobody.to_string().contains("names no server"), "{nobody}");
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

/// The public half of `issued`'s certificate, in DER: what tells two keys
/// apart.
fn public(issued: &Issued) -> Vec<u8> {
    X509::from_pem(issued.certificate().as_bytes())
        .expect("a certificate")
        .public_key()
        .expect("its key")
        .public_key_to_der()
        .expect("DER")
}

#[test]
fn an_app_s_client_intermediate_has_the_same_key_at_every_issue_and_its_own() {
    // Q-279: derived from the root's key for the app alone -- the same at
    // every boot, read back from the vault or not, and another app's and
    // another root's another.
    let root = made();
    let again = Root::read(root.entry().expect("written").expose_secret()).expect("read");
    let now = SystemTime::now();
    let notes = root.clients("notes", now).expect("issued");
    assert_eq!(
        public(&notes),
        public(&again.clients("notes", now).expect("issued"))
    );
    assert_eq!(
        public(&notes),
        public(
            &root
                .clients("notes", now + Duration::from_hours(24))
                .expect("issued")
        )
    );
    assert_ne!(
        public(&notes),
        public(&root.clients("wiki", now).expect("issued"))
    );
    assert_ne!(
        public(&notes),
        public(&made().clients("notes", now).expect("issued"))
    );
    // A key of its own, not the servers' intermediate's, which is afresh.
    assert_ne!(public(&notes), public(&root.servers(now).expect("issued")));
    // For the app, by its name, under the root's.
    let (_, text) = {
        let scratch = Scratch::new("clients-subject");
        let file = scratch.file("clients.pem", notes.certificate());
        openssl(&["x509", "-noout", "-subject", "-in"], &[&file])
    };
    assert!(text.contains("atomos gateway clients of notes"), "{text}");
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_verifies_a_client_against_the_intermediate_of_a_later_boot() {
    // What a device keeps: a certificate the app issued at one boot, which
    // the intermediate issued at the next verifies -- as a client, and not
    // as a server.
    let root = made();
    let now = SystemTime::now();
    let first = root.clients("notes", now).expect("issued");
    let device = first.client("sensor-hall", 30, now).expect("issued");
    let later = root
        .clients("notes", now + Duration::from_hours(1))
        .expect("issued");
    let scratch = Scratch::new("clients");
    let root_file = scratch.file("root.pem", &root.certificate().expect("its certificate"));
    let by = scratch.file("later.pem", later.certificate());
    let leaf = scratch.file("device.pem", device.certificate());
    let verify = |purpose: &str, by: &Path| {
        openssl(
            &["verify", "-purpose", purpose, "-CAfile"],
            &[&root_file, Path::new("-untrusted"), by, &leaf],
        )
    };
    let (ok, said) = verify("sslclient", &by);
    assert!(ok, "{said}");
    let (ok, said) = verify("sslserver", &by);
    assert!(!ok, "a client's certificate is no server's: {said}");
    // Caddy's way: the intermediate alone as what it trusts.
    let (ok, said) = openssl(
        &[
            "verify",
            "-partial_chain",
            "-purpose",
            "sslclient",
            "-CAfile",
        ],
        &[&by, &leaf],
    );
    assert!(ok, "{said}");
    // Another app's intermediate does not.
    let other = scratch.file(
        "other.pem",
        root.clients("wiki", now).expect("issued").certificate(),
    );
    let (ok, said) = verify("sslclient", &other);
    assert!(!ok, "{said}");
    // Its key is the certificate's, and the device's lives thirty days.
    let key = scratch.file("device.key", device.key().expose_secret());
    let (_, of_certificate) = openssl(&["x509", "-noout", "-pubkey", "-in"], &[&leaf]);
    let (_, of_key) = openssl(&["pkey", "-pubout", "-in"], &[&key]);
    assert_eq!(of_certificate, of_key);
    assert!(
        device.ends() - first.ends() < 0,
        "within the intermediate's year"
    );
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_holds_a_postgresql_client_to_its_own_authority_and_no_other() {
    // Q-264: the server trusts the authority it is given at a boot, and
    // nothing else -- no chain short of a root, as PostgreSQL verifies. A
    // client issued on the build machine verifies against the authority of a
    // later boot; one an app's intermediate issued, under the instance's
    // root, does not, whatever it is called.
    let root = made();
    let now = SystemTime::now();
    let issuing = root.postgres_clients(now).expect("issued");
    let client = issuing.client("reporting", 365, now).expect("issued");
    // Half an hour on, which its hour of skew makes valid now.
    let later = root
        .postgres_clients(now + Duration::from_mins(30))
        .expect("issued");
    assert_eq!(public(&issuing), public(&later));
    assert_ne!(
        public(&issuing),
        public(&root.clients("postgres", now).expect("issued"))
    );
    let scratch = Scratch::new("postgres-clients");
    let anchor = scratch.file("later.pem", later.certificate());
    let leaf = scratch.file("reporting.pem", client.certificate());
    let verify = |leaf: &Path| {
        openssl(
            &["verify", "-x509_strict", "-purpose", "sslclient", "-CAfile"],
            &[&anchor, leaf],
        )
    };
    let (ok, said) = verify(&leaf);
    assert!(ok, "{said}");
    let app = root.clients("notes", now).expect("issued");
    let minted = scratch.file(
        "minted.pem",
        &format!(
            "{}{}",
            app.client("reporting", 30, now)
                .expect("issued")
                .certificate(),
            app.certificate()
        ),
    );
    let (ok, said) = verify(&minted);
    assert!(!ok, "an app's client is no PostgreSQL client: {said}");
    let (_, text) = openssl(
        &["x509", "-noout", "-subject", "-issuer", "-in"],
        &[&anchor],
    );
    assert!(
        text.contains("subject=CN=atomos gateway PostgreSQL clients")
            && text.contains("issuer=CN=atomos gateway PostgreSQL clients"),
        "its own root: {text}"
    );
}
