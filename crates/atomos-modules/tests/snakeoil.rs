// SPDX-License-Identifier: Apache-2.0

//! The snakeoil pair as the machine makes it at its start, made here by the
//! same commands under a directory of the test's own, and asked of OpenSSL:
//! what ssl-cert's `make-ssl-cert generate-default-snakeoil` makes -- a
//! key of 2048 bits, a SHA-256 certificate for the machine's name, not a
//! CA's, and a link that names it by its hash -- with the key readable by
//! its group alone.
//!
//! The machine makes it without `make-ssl-cert`, which sources debconf at
//! its first line, as no finished image carries debconf (Q-402): a
//! machine with ssl-cert made no pair at all, and every claim on it failed
//! (stage 3, 2026-12-13).

use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

use atomos_modules::machine_unique::SNAKEOIL_PAIR;

/// What the unit runs first: the commands that make the pair.
fn made() -> &'static str {
    SNAKEOIL_PAIR
        .before
        .first()
        .and_then(|command| command.get(2))
        .copied()
        .expect("the commands that make the pair")
}

#[test]
fn the_pair_is_made_by_sh_without_ssl_cert_s_program() {
    let first = SNAKEOIL_PAIR.before.first().copied().unwrap_or_default();
    assert_eq!(first.get(..2), Some(&["/bin/sh", "-c"][..]));
    assert!(!made().contains("make-ssl-cert") && !made().contains("debconf"));
}

#[test]
#[ignore = "an oracle: needs sh and openssl, and the mechanism stage runs it"]
fn openssl_makes_and_reads_the_pair_as_ssl_cert_makes_it() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-snakeoil-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let ssl = temporary.path().join("ssl");
    for directory in ["certs", "private"] {
        std::fs::create_dir_all(ssl.join(directory)).expect("a directory");
    }
    // Under the test's own directory, and the key left the test's: only
    // root may give a file to root.
    let script = made()
        .replace("/etc/ssl", &ssl.display().to_string())
        .replace("chown root:ssl-cert", "true");
    for _ in 0..2 {
        let out = Command::new("sh")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("sh runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mode = |path: &std::path::Path| {
        std::fs::metadata(path).expect("made").permissions().mode() & 0o7777
    };
    let key = ssl.join("private/ssl-cert-snakeoil.key");
    let certificate = ssl.join("certs/ssl-cert-snakeoil.pem");
    assert_eq!(mode(&key), 0o640);
    assert_eq!(mode(&certificate), 0o644);
    // One link by its hash, made twice: the second start finds it.
    let links: Vec<String> = std::fs::read_dir(ssl.join("certs"))
        .expect("the certificates")
        .filter_map(Result::ok)
        .filter(|entry| {
            std::fs::read_link(entry.path())
                .is_ok_and(|target| target.as_os_str() == "ssl-cert-snakeoil.pem")
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(links.len(), 1, "{links:?}");
    let hash = Command::new("openssl")
        .args(["x509", "-hash", "-noout", "-in"])
        .arg(&certificate)
        .output()
        .expect("openssl runs");
    assert_eq!(
        format!("{}.0", String::from_utf8_lossy(&hash.stdout).trim()),
        links[0]
    );
    let text = Command::new("openssl")
        .args(["x509", "-noout", "-text", "-in"])
        .arg(&certificate)
        .output()
        .expect("openssl runs");
    let text = String::from_utf8_lossy(&text.stdout);
    for said in [
        "Signature Algorithm: sha256WithRSAEncryption",
        "Public-Key: (2048 bit)",
        "CA:FALSE",
        "X509v3 Subject Alternative Name",
    ] {
        assert!(text.contains(said), "{said:?} in {text}");
    }
    // The key is the certificate's.
    let public = |arguments: &[&str], path: &std::path::Path| {
        Command::new("openssl")
            .args(arguments)
            .arg(path)
            .output()
            .expect("openssl runs")
            .stdout
    };
    assert_eq!(
        public(&["pkey", "-pubout", "-in"], &key),
        public(&["x509", "-noout", "-pubkey", "-in"], &certificate)
    );
}
