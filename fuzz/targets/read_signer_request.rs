// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TPM-7, REQ-TPM-9, REQ-TPM-31, REQ-TPM-32, REQ-TPM-35, REQ-TPM-36, REQ-BUILD-785.
//! Technique: property. Oracle: relation.
//! What the device signer and the signer beside a build read (§7: every
//! parser boundary, roadmap M4.69 and M15.155), the first byte choosing:
//!
//! - `0`: the rest as a request on its socket, through
//!   `protocol::Request::read`: a request read is the record it reads from
//!   when written again;
//! - `1`: the rest as an answer to each operation, through
//!   `protocol::Answer::read`, which a caller reads: an answer read is the
//!   record it reads from when written again;
//! - `2`: the rest as the image's admissions, through
//!   `admission::Admissions::read`: a list read is the text it reads from
//!   when written again;
//! - `3`: the rest as a request a TLS key's holder checks, through
//!   `tls::signed` for each TLS purpose, its server's TLS 1.2 exception
//!   declared: a key signs its own purpose's request alone; what a TLS 1.3
//!   key signs reads back as its role's `CertificateVerify` content over
//!   the transcript asked, what an EAP-TLS client's key signs is the
//!   messages asked, framed as a client's handshake; and the rest as such messages, through
//!   `client_handshake_framing`: what it accepts begins with a `ClientHello`.
//!
//! A request comes from any process that connects, or from the build a
//! signer answers; an answer from the signer; the admissions from the
//! image.
//!
//! Checksums: none.

use atomos_cryptography::policy::{Allowance, DeclaredException, Named};
use atomos_cryptography::tls::Exceptions;
use atomos_cryptography::tls::forwarding::{
    SignatureDigest, client_handshake_framing, read_certificate_verify,
};
use atomos_signer::admission::Admissions;
use atomos_signer::protocol::{Answer, Operation, Purpose, Request};
use atomos_signer::tls::signed;

/// A request a TLS key's holder checks, for each TLS purpose.
fn checked(rest: &[u8]) {
    if client_handshake_framing(rest).is_ok() {
        assert_eq!(
            rest.first(),
            Some(&1),
            "a handshake framed without its ClientHello"
        );
    }
    let Ok(request) = Request::read(rest) else {
        return;
    };
    let exceptions = match &request {
        Request::SignCertificateVerify12 { server, .. } => Exceptions::of(&[DeclaredException {
            named: Named::Server(server.clone()),
            allows: Allowance::Tls12,
        }]),
        _ => Exceptions::none(),
    };
    for purpose in [
        Purpose::TlsServer,
        Purpose::TlsClient,
        Purpose::EapTlsClient,
    ] {
        let Ok(made) = signed(purpose, &request, SignatureDigest::Sha384, &exceptions) else {
            continue;
        };
        assert_eq!(
            request.operation().purpose(),
            purpose,
            "a key signed another purpose's request"
        );
        match &request {
            Request::SignCertificateVerify {
                role, transcript, ..
            } => {
                assert_eq!(
                    made.digest,
                    SignatureDigest::Sha384,
                    "another digest than the curve's"
                );
                assert_eq!(
                    read_certificate_verify(*role, &made.content).as_ref(),
                    Ok(transcript),
                    "signed content that is not its role's CertificateVerify"
                );
            }
            Request::SignCertificateVerify12 {
                digest, messages, ..
            } => {
                assert_eq!(made.digest, *digest, "another digest than the one asked");
                assert_eq!(
                    &made.content, messages,
                    "signed content that is not the messages"
                );
                assert!(
                    client_handshake_framing(messages).is_ok(),
                    "an unframed handshake signed"
                );
            }
            _ => panic!("a TLS key signed {:?}", request.operation()),
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 4 {
        0 => {
            if let Ok(request) = Request::read(rest) {
                assert_eq!(
                    request.encoded().expect("encoded").as_slice(),
                    rest,
                    "a request written again differs"
                );
            }
        }
        1 => {
            for operation in Operation::ALL {
                if let Ok(answer) = Answer::read(rest, operation) {
                    assert_eq!(
                        answer.encoded().expect("encoded").as_slice(),
                        rest,
                        "an answer written again differs"
                    );
                }
            }
        }
        2 => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if let Ok(admissions) = Admissions::read(text) {
                assert_eq!(admissions.written(), text, "a list written again differs");
            }
        }
        _ => checked(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
