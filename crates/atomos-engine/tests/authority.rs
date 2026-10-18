// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134), held to what OpenSSL makes of it: a chain that
//! verifies, names under the instance's domain and no others, each
//! intermediate for its one purpose, and the lifetimes Q-162 gives them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use atomos_engine::authority::{Authority, Certified, INTERMEDIATE_DAYS, ROOT_DAYS};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};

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
/// `clients` -- for `purpose`, as Caddy or the build would sign one: a
/// server's with its name as the name it serves, a person's with it as the
/// name of who holds it and no DNS name at all.
fn leaf(by: (&str, &Certified), name: &str, purpose: ExtendedKeyUsagePurpose) -> String {
    let (called, by) = by;
    let issuing = KeyPair::from_pem(by.key()).expect("the intermediate's key");
    let mut issuing_params = CertificateParams::default();
    issuing_params.distinguished_name = DistinguishedName::new();
    issuing_params
        .distinguished_name
        .push(DnType::CommonName, format!("atomos gateway {called}"));
    let issuer = Issuer::new(issuing_params, issuing);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("a key");
    let mut params = if purpose == ExtendedKeyUsagePurpose::ClientAuth {
        let mut person = CertificateParams::default();
        person.distinguished_name = DistinguishedName::new();
        person.distinguished_name.push(DnType::CommonName, name);
        person
    } else {
        CertificateParams::new(vec![name.to_owned()]).expect("a name")
    };
    params.extended_key_usages = vec![purpose];
    params.signed_by(&key, &issuer).expect("signed").pem()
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
            ("servers", &authority.servers),
            "grafana.office.example.com",
            ExtendedKeyUsagePurpose::ServerAuth,
        ),
        "sslserver",
    );
    assert!(ok, "a name under the domain: {said}");
    let (ok, said) = verify(
        "theirs.pem",
        &servers,
        &leaf(
            ("servers", &authority.servers),
            "bank.example.net",
            ExtendedKeyUsagePurpose::ServerAuth,
        ),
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
        &leaf(
            ("clients", &authority.clients),
            "nick",
            ExtendedKeyUsagePurpose::ClientAuth,
        ),
        "sslclient",
    );
    assert!(ok, "a person's certificate: {said}");
    let (ok, said) = verify(
        "posing.pem",
        &clients,
        &leaf(
            ("clients", &authority.clients),
            "grafana.office.example.com",
            ExtendedKeyUsagePurpose::ServerAuth,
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
