// SPDX-License-Identifier: Apache-2.0

//! An X.509 certificate as atomos reads one (§7: every parser boundary;
//! decision 0261): DER, PEM, and a PEM chain, through atomos-cryptography
//! down to OpenSSL's decoder in atomos-openssl's binding -- the first
//! certificate of a TLS server's chain, a Secure Boot db certificate, the
//! project's CA root in the vault. What reads is said back: its names,
//! its times, its key and its DER written again, which must read as itself.
//!
//! Checksums: none.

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
    let _ = certificate.is_authority();
    let _ = certificate.path_length();
    // A name no IA5String holds is refused, the certificate's other names
    // with it; what is read counts no more names than the extension holds.
    if let (Ok(dns), Ok(uris)) = (certificate.dns_names(), certificate.uris()) {
        assert!(uris.len() + dns.len() <= certificate.alternative_names());
    }
    if let Ok(public) = certificate.public_key() {
        let _ = public.kind();
        let _ = public.bits();
        assert!(public.security_bits() <= 256);
        let _ = public.der();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
