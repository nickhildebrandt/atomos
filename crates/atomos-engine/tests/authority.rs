// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134), held to what OpenSSL makes of it: a chain that
//! verifies, names under the instance's domain and no others, each
//! intermediate for its one purpose, and the lifetimes Q-162 gives them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use atomos_engine::authority::{Authority, Certified, INTERMEDIATE_DAYS, ROOT_DAYS};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::extension::{ExtendedKeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};

/// What a leaf is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Serving,
    Proving,
}

const DOMAIN: &str = "office.example.com";

fn made() -> Authority {
    Authority::made("gateway", DOMAIN, SystemTime::now()).expect("a CA")
}

#[test]
fn every_key_is_pkcs8_and_no_key_is_printed() {
    let authority = made();
    for (what, certified) in [
        ("root", &authority.root),
        ("servers", &authority.servers),
        ("clients", &authority.clients),
    ] {
        assert!(
            certified
                .certificate()
                .starts_with("-----BEGIN CERTIFICATE-----\n"),
            "{what}"
        );
        assert!(
            certified.key().starts_with("-----BEGIN PRIVATE KEY-----\n"),
            "{what}"
        );
        let shown = format!("{certified:?}");
        assert!(!shown.contains("PRIVATE KEY"), "{what}: {shown}");
    }
}

#[test]
fn two_cas_share_nothing() {
    let (one, other) = (made(), made());
    assert_ne!(one.root.key(), other.root.key());
    assert_ne!(one.servers.key(), other.servers.key());
    assert_ne!(one.root.certificate(), other.root.certificate());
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

/// A leaf for `name`, signed by the intermediate `by` -- `servers` or
/// `clients` -- for `purpose`, as Caddy or an app would sign one: a server's
/// with its name as the name it serves, a client's with it as the name of who
/// holds it and no DNS name at all.
fn leaf(by: &Certified, name: &str, purpose: Purpose) -> String {
    let issuing = PKey::private_key_from_pem(by.key().as_bytes()).expect("the intermediate's key");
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
    let mut usage = ExtendedKeyUsage::new();
    match purpose {
        Purpose::Serving => {
            usage.server_auth();
            let names = SubjectAlternativeName::new()
                .dns(name)
                .build(&builder.x509v3_context(Some(&issuer), None))
                .expect("a name");
            builder.append_extension(names).expect("named");
        }
        Purpose::Proving => {
            usage.client_auth();
        }
    }
    builder
        .append_extension(usage.build().expect("a purpose"))
        .expect("for it");
    builder
        .sign(&issuing, MessageDigest::sha384())
        .expect("signed");
    String::from_utf8(builder.build().to_pem().expect("PEM")).expect("text")
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_verifies_each_intermediate_against_the_root() {
    let authority = made();
    let scratch = Scratch::new("chain");
    let root = scratch.file("root.pem", authority.root.certificate());
    for (name, certified) in [
        ("servers", &authority.servers),
        ("clients", &authority.clients),
    ] {
        let intermediate = scratch.file(&format!("{name}.pem"), certified.certificate());
        let (ok, said) = openssl(&["verify", "-CAfile"], &[&root, &intermediate]);
        assert!(ok, "{name}: {said}");
    }
    // P-384 and SHA-384 throughout (Q-202).
    for (name, certified) in [
        ("root", &authority.root),
        ("servers", &authority.servers),
        ("clients", &authority.clients),
    ] {
        let certificate = scratch.file(&format!("{name}.text"), certified.certificate());
        let (_, text) = openssl(&["x509", "-noout", "-text", "-in"], &[&certificate]);
        assert!(text.contains("ASN1 OID: secp384r1"), "{name}: {text}");
        assert!(
            text.contains("Signature Algorithm: ecdsa-with-SHA384"),
            "{name}: {text}"
        );
    }
    // And each key is its certificate's.
    for (name, certified) in [
        ("root", &authority.root),
        ("servers", &authority.servers),
        ("clients", &authority.clients),
    ] {
        let certificate = scratch.file(&format!("{name}.crt"), certified.certificate());
        let key = scratch.file(&format!("{name}.key"), certified.key());
        let (_, of_certificate) = openssl(&["x509", "-noout", "-pubkey", "-in"], &[&certificate]);
        let (_, of_key) = openssl(&["pkey", "-pubout", "-in"], &[&key]);
        assert_eq!(of_certificate, of_key, "{name}");
    }
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_holds_the_servers_to_the_domain_and_each_intermediate_to_its_purpose() {
    let authority = made();
    let scratch = Scratch::new("names");
    let root = scratch.file("root.pem", authority.root.certificate());
    let servers = scratch.file("servers.pem", authority.servers.certificate());
    let clients = scratch.file("clients.pem", authority.clients.certificate());
    let verify = |name: &str, by: &Path, leaf: &str, purpose: &str| {
        let leaf = scratch.file(name, leaf);
        openssl(
            &["verify", "-purpose", purpose, "-CAfile"],
            &[&root, Path::new("-untrusted"), by, &leaf],
        )
    };

    let (ok, said) = verify(
        "ours.pem",
        &servers,
        &leaf(
            &authority.servers,
            "grafana.office.example.com",
            Purpose::Serving,
        ),
        "sslserver",
    );
    assert!(ok, "a name under the domain: {said}");
    let (ok, said) = verify(
        "theirs.pem",
        &servers,
        &leaf(&authority.servers, "bank.example.net", Purpose::Serving),
        "sslserver",
    );
    assert!(
        !ok && said.contains("permitted subtree violation"),
        "{said}"
    );
    // The clients' intermediate proves who a client is, and serves nothing.
    let (ok, said) = verify(
        "client.pem",
        &clients,
        &leaf(&authority.clients, "sensor-hall", Purpose::Proving),
        "sslclient",
    );
    assert!(ok, "a device's certificate: {said}");
    let (ok, said) = verify(
        "posing.pem",
        &clients,
        &leaf(
            &authority.clients,
            "grafana.office.example.com",
            Purpose::Serving,
        ),
        "sslserver",
    );
    assert!(!ok, "a server signed by the clients' intermediate: {said}");
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_reads_the_lifetimes_q_162_gives() {
    let authority = made();
    let scratch = Scratch::new("lifetimes");
    let day = 86_400;
    // `-checkend n` succeeds when the certificate is still good n seconds
    // from now.
    for (name, certified, days) in [
        ("root", &authority.root, ROOT_DAYS),
        ("servers", &authority.servers, INTERMEDIATE_DAYS),
        ("clients", &authority.clients, INTERMEDIATE_DAYS),
    ] {
        let certificate = scratch.file(&format!("{name}.pem"), certified.certificate());
        let almost = ((days - 1) * day).to_string();
        let beyond = ((days + 1) * day).to_string();
        let (ok, said) = openssl(
            &["x509", "-noout", "-checkend", &almost, "-in"],
            &[&certificate],
        );
        assert!(ok, "{name} is good for {days} days: {said}");
        let (ok, said) = openssl(
            &["x509", "-noout", "-checkend", &beyond, "-in"],
            &[&certificate],
        );
        assert!(!ok, "{name} is good for no longer: {said}");
    }
}
