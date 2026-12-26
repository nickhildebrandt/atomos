// SPDX-License-Identifier: Apache-2.0

//! An X.509 certificate as atomos reads one (§7: every parser boundary;
//! decision 0261): DER, PEM, and a PEM chain, through atomos-cryptography
//! down to OpenSSL's decoder in atomos-openssl's binding -- the first
//! certificate of a TLS server's chain, a Secure Boot db certificate, the
//! internal CA's root in the vault. What reads is said back: its names,
//! its times, its key and its DER written again, which must read as itself.

use atomos_cryptography::certificate;

/// One run: the bytes as what was handed over.
fn exercise(data: &[u8]) {
    if let Ok(certificate) = certificate::Certificate::read_der(data) {
        said(&certificate);
        let written = certificate.der().expect("a certificate read is written");
        let again = certificate::Certificate::read_der(&written).expect("what was written reads");
        assert_eq!(again.der().expect("written again"), written);
    }
    if let Ok(chain) = certificate::Certificate::read_pem_chain(data) {
        for certificate in &chain {
            said(certificate);
        }
    }
    if let Ok(certificate) = certificate::Certificate::read_pem(data) {
        said(&certificate);
    }
}

/// Everything a reader of a certificate asks of it.
fn said(certificate: &certificate::Certificate) {
    let _ = certificate.subject_common_name();
    let _ = certificate.issuer_common_name();
    let _ = certificate.issuer_der();
    let _ = certificate.serial();
    let _ = certificate.subject_name_hash();
    let _ = certificate.not_before();
    let _ = certificate.not_after();
    let _ = certificate.fingerprint();
    let _ = certificate.dns_names();
    let _ = certificate.is_authority();
    let _ = certificate.path_length();
    let uris = certificate.uris();
    assert!(uris.len() + certificate.dns_names().len() <= certificate.alternative_names());
    if let Ok(public) = certificate.public_key() {
        let _ = public.kind();
        let _ = public.bits();
        assert!(public.security_bits() <= 256);
        let _ = public.der();
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("decode_certificate: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
