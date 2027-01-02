// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CRYPTO-290, REQ-CRYPTO-291. Technique: property. Oracle:
//! invariant.
//!
//! A certification request (PKCS #10, RFC 2986) as atomos-cryptography
//! reads one (§7: every parser boundary): bytes from outside, as an
//! authority's ACME server is handed them at an order's finalisation, down
//! to OpenSSL's decoder in atomos-openssl's binding. The reading ends in a
//! request or a refusal by name, never in a panic; what reads is asked
//! everything an issuer asks of it -- its subject, its names, its key --
//! names something, its common name is text, each DNS name a host's name
//! and each URI an absolute URI, and its DER is the input, which reads as
//! itself again.
//! The input is read admitting every extension a request may ask for, and
//! again admitting its alternative names alone, which reads no request the
//! first did not.
//!
//! Checksums: none.

use atomos_cryptography::certificate::{AlternativeName, RequestedExtension, SigningRequest};

/// Every extension a request may be admitted to ask for.
const EVERY: [RequestedExtension; 4] = [
    RequestedExtension::AlternativeNames,
    RequestedExtension::Usage,
    RequestedExtension::ExtendedUsage,
    RequestedExtension::Constraints,
];

/// One run: the bytes as what was handed over.
fn exercise(data: &[u8]) {
    let every = SigningRequest::read_der(data, &EVERY);
    let names_alone = SigningRequest::read_der(data, &[RequestedExtension::AlternativeNames]);
    assert!(
        every.is_ok() || names_alone.is_err(),
        "admitting more reads no less"
    );
    let Ok(request) = every else {
        return;
    };
    assert_eq!(
        request.der(),
        data,
        "a request read is the bytes it was read from"
    );
    let names = request.names();
    assert!(
        request.subject_common_name().is_some() || !names.is_empty(),
        "a request read names something"
    );
    if let Some(subject) = request.subject_common_name() {
        assert!(
            !subject.is_empty() && !subject.chars().any(char::is_control),
            "a common name read is text: {subject:?}"
        );
    }
    for name in &names {
        match name {
            AlternativeName::Dns(host) => assert!(
                atomos_dns::name::is_host_name(host.as_str()),
                "a DNS name read is a host's name: {host:?}"
            ),
            AlternativeName::Uri(uri) => assert!(
                atomos_uri::Reference::read(uri).is_ok_and(|read| read.scheme().is_some()),
                "a URI read is an absolute URI: {uri:?}"
            ),
            AlternativeName::Address(_) => {}
        }
    }
    let _ = request.public_key().der();
    let again = SigningRequest::read_der(request.der(), &EVERY).expect("what was read reads again");
    assert_eq!(again.names(), names);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
