// SPDX-License-Identifier: Apache-2.0

//! What a TLS key signs, built by its holder from the typed request: the
//! check that stands on the holder's side, before its key is used, for
//! every holder of the one forwarding key object
//! (`atomos_cryptography::tls::forwarding`) -- the device signer, the
//! edge's key process -- never only in the asker.
//!
//! - **TLS 1.3** (RFC 8446 section 4.4.3): a key signs only the
//!   `CertificateVerify` of its own role, its purpose's -- a server's key
//!   never a client's --, over a transcript hash of its suite's length,
//!   which the request's reading held to its algorithm. The holder writes
//!   the 64 spaces, the context string and the nought itself
//!   ([`atomos_cryptography::tls::forwarding::certificate_verify_content`]),
//!   so that nothing but such an input reaches the key.
//! - **TLS 1.2's client form** (RFC 5246 section 7.4.8), for an EAP-TLS
//!   client's key alone: only toward a server the holder's own
//!   configuration declares the exception `tls_1_2` for (Q-411, Q-412,
//!   D-20261227-2253-12), refused otherwise naming the exception and where
//!   it is declared; over handshake messages framed as a client's
//!   handshake up to its `CertificateVerify`
//!   ([`atomos_cryptography::tls::forwarding::client_handshake_framing`]);
//!   and toward the server those messages show alone: the server asked
//!   must be a DNS name of the server's certificate in them
//!   ([`atomos_cryptography::tls::forwarding::server_certificate`]), which
//!   the signature takes in, so that an asker admitted to the key cannot
//!   claim an excepted server's name for a handshake with another.
//!   No TLS 1.2 server form exists: atomos serves TLS 1.3 alone.
//!
//! A request of another purpose's operation is refused: a TLS key signs
//! nothing else -- no JWS, no CSR, no SSH, no raw digest.

use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::policy::Allowance;
use atomos_cryptography::tls::Exceptions;
use atomos_cryptography::tls::forwarding::{
    SignatureDigest, Unformed, certificate_verify_content, server_certificate,
};

use crate::protocol::{Operation, Purpose, Request};

/// What a TLS key signs, and with which digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The digest the signature is made with.
    pub digest: SignatureDigest,
    /// The content, as the holder built or read it.
    pub content: Vec<u8>,
}

/// Why a holder refuses to sign.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The request is no TLS key's operation.
    #[error("{0} is no operation of a TLS key: a TLS key signs its CertificateVerify alone")]
    Untls(Operation),
    /// The key is of another purpose than the operation's.
    #[error(
        "{asked} was asked of a key of {key}: a key signs for its own purpose alone, a server's \
         never a client's CertificateVerify"
    )]
    Purpose {
        /// The key's purpose.
        key: &'static str,
        /// The operation asked.
        asked: Operation,
    },
    /// TLS 1.2 toward a server no declared exception names.
    #[error(
        "TLS 1.2's client CertificateVerify toward {server} is signed only under a declared \
         exception, and none is declared for it: the project's cryptographic_exceptions, \
         `server: {server}` with `allows: tls_1_2` (Q-412), written to \
         /etc/atomos/cryptographic-exceptions"
    )]
    Unexcepted {
        /// The server.
        server: String,
    },
    /// TLS 1.2 toward a server whose certificate, in the handshake signed,
    /// does not name the server asked: the exception is held to the server
    /// the handshake shows, never to the name an asker gives.
    #[error(
        "TLS 1.2's client CertificateVerify was asked toward {server}, and the handshake it signs \
         carries the certificate of {names:?}: an exception holds for the server the handshake \
         shows alone"
    )]
    Unnamed {
        /// The server asked.
        server: String,
        /// The DNS names of the server's certificate in the handshake.
        names: Vec<String>,
    },
    /// The server's certificate in TLS 1.2's messages could not be read.
    #[error("the server's certificate in the handshake could not be read: {0}")]
    Uncertified(String),
    /// TLS 1.2's messages are no client's handshake.
    #[error(transparent)]
    Unformed(#[from] Unformed),
}

/// What the key of `purpose` signs for `request`, its TLS 1.3 signatures
/// with `curve_digest`, the digest its curve is bound to: built by the
/// holder, after the holder's own check, toward the exceptions its own
/// configuration declares.
///
/// # Errors
///
/// [`Refused`], naming why.
pub fn signed(
    purpose: Purpose,
    request: &Request,
    curve_digest: SignatureDigest,
    exceptions: &Exceptions,
) -> Result<Signed, Refused> {
    let asked = request.operation();
    if asked.purpose() != purpose {
        return Err(Refused::Purpose {
            key: purpose.word(),
            asked,
        });
    }
    match request {
        Request::SignCertificateVerify {
            role, transcript, ..
        } => Ok(Signed {
            digest: curve_digest,
            content: certificate_verify_content(*role, transcript),
        }),
        Request::SignCertificateVerify12 {
            server,
            digest,
            messages,
            ..
        } => {
            let names = Certificate::read_der(server_certificate(messages)?)
                .and_then(|certificate| certificate.dns_names())
                .map_err(|refused| Refused::Uncertified(refused.to_string()))?;
            if !names.iter().any(|name| name.eq_ignore_ascii_case(server)) {
                return Err(Refused::Unnamed {
                    server: server.clone(),
                    names,
                });
            }
            if exceptions.allowed(server) != Some(Allowance::Tls12) {
                return Err(Refused::Unexcepted {
                    server: server.clone(),
                });
            }
            Ok(Signed {
                digest: *digest,
                content: messages.clone(),
            })
        }
        _ => Err(Refused::Untls(asked)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::certificate::{
        AlternativeName, ExtendedKeyUsage, Issuer, Request as CertificateRequest, Role, Serial,
        issue,
    };
    use atomos_cryptography::key::PrivateKey;
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_cryptography::policy::{Allowance, DeclaredException, Named};
    use atomos_cryptography::tls::Exceptions;
    use atomos_cryptography::tls::forwarding::{
        Role as Side, SignatureDigest, TranscriptHash, Unformed,
    };
    use proptest::prelude::*;

    use super::{Refused, Signed, signed};
    use crate::protocol::{BootStart, Operation, Purpose, Request};

    /// A handshake message of `kind`, of five bytes.
    fn message(kind: u8) -> Vec<u8> {
        vec![kind, 0, 0, 5, 1, 2, 3, 4, 5]
    }

    /// `bytes` after their 24-bit length, as TLS frames a message's body
    /// and a certificate list's items.
    fn lengthed(bytes: &[u8]) -> Vec<u8> {
        let length = u32::try_from(bytes.len()).expect("a length").to_be_bytes();
        [&length[1..], bytes].concat()
    }

    /// The DER of a server's certificate whose `subjectAltName` is the DNS
    /// names `names`, signed by its own key.
    fn certificate(names: &[&str]) -> Vec<u8> {
        let key = PrivateKey::made(KeyKind::TestServer).expect("a key");
        let names: Vec<AlternativeName<'_>> = names
            .iter()
            .map(|name| AlternativeName::Dns(name))
            .collect();
        issue(
            &CertificateRequest {
                subject: None,
                serial: Serial::Fixed(1),
                from: 0,
                until: 4_102_444_800,
                role: Role::Leaf,
                usage: Some(ExtendedKeyUsage::Server),
                names: &names,
                permitted: None,
            },
            &key.public().expect("public"),
            Issuer::Itself(&key),
        )
        .expect("issued")
        .der()
        .expect("DER")
    }

    /// A client's handshake up to its `CertificateVerify` with a server
    /// whose certificate names `names`.
    fn handshake_with(names: &[&str]) -> Vec<u8> {
        let list = lengthed(&lengthed(&certificate(names)));
        [
            message(1),
            message(2),
            [&[11_u8][..], &lengthed(&list)].concat(),
            message(12),
            message(13),
            message(14),
            message(11),
            message(16),
        ]
        .concat()
    }

    /// A client's handshake up to its `CertificateVerify` with
    /// `radius.example`.
    fn handshake() -> Vec<u8> {
        handshake_with(&["radius.example"])
    }

    /// The exceptions declaring TLS 1.2 for `server`.
    fn excepting(server: &str) -> Exceptions {
        Exceptions::of(&[DeclaredException {
            named: Named::Server(server.to_owned()),
            allows: Allowance::Tls12,
        }])
    }

    /// TLS 1.2's request toward `server` over `messages`.
    fn twelve(server: &str, messages: Vec<u8>) -> Request {
        Request::SignCertificateVerify12 {
            kept: b"eap".to_vec(),
            server: server.to_owned(),
            digest: SignatureDigest::Sha384,
            messages,
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TPM-35. Technique: property. Oracle:
        /// specification (RFC 8446 section 4.4.3). What a key of a TLS 1.3
        /// purpose signs is exactly the `CertificateVerify` content of its
        /// role over the transcript hash asked, with its curve's digest.
        #[test]
        fn a_tls_1_3_key_signs_exactly_its_role_s_content(
            server in any::<bool>(),
            long in any::<bool>(),
            bytes in proptest::collection::vec(any::<u8>(), 48),
        ) {
            let role = if server { Side::Server } else { Side::Client };
            let purpose = if server { Purpose::TlsServer } else { Purpose::TlsClient };
            let transcript = TranscriptHash::of(&bytes[..if long { 48 } else { 32 }]).expect("a hash");
            let request = Request::SignCertificateVerify { role, kept: vec![1], transcript };
            let made = signed(purpose, &request, SignatureDigest::Sha384, &Exceptions::none());
            // The content written out, byte by byte, as the RFC lays it.
            let context: &[u8] = if server {
                b"TLS 1.3, server CertificateVerify"
            } else {
                b"TLS 1.3, client CertificateVerify"
            };
            let mut content = vec![0x20; 64];
            content.extend_from_slice(context);
            content.push(0);
            content.extend_from_slice(&bytes[..if long { 48 } else { 32 }]);
            prop_assert_eq!(made, Ok(Signed { digest: SignatureDigest::Sha384, content }));
        }
    }

    /// Verifies: REQ-TPM-35, REQ-TPM-36. Technique: partition. Oracle:
    /// specification (RFC 8446 section 4.4.3; Q-412). Each request a key
    /// of another purpose is asked is refused naming both.
    #[test]
    fn a_key_signs_for_its_own_purpose_alone() {
        let transcript = TranscriptHash::Sha256([3; 32]);
        let client = Request::SignCertificateVerify {
            role: Side::Client,
            kept: vec![1],
            transcript,
        };
        let server = Request::SignCertificateVerify {
            role: Side::Server,
            kept: vec![1],
            transcript,
        };
        let none = Exceptions::none();
        for (purpose, request, asked) in [
            (
                Purpose::TlsServer,
                &client,
                Operation::SignClientCertificateVerify,
            ),
            (
                Purpose::TlsClient,
                &server,
                Operation::SignServerCertificateVerify,
            ),
            (
                Purpose::EapTlsClient,
                &client,
                Operation::SignClientCertificateVerify,
            ),
            (
                Purpose::TlsServer,
                &twelve("radius.example", handshake()),
                Operation::SignEapTlsCertificateVerify12,
            ),
        ] {
            let refused =
                signed(purpose, request, SignatureDigest::Sha256, &none).expect_err("refused");
            assert_eq!(
                refused,
                Refused::Purpose {
                    key: purpose.word(),
                    asked
                }
            );
            assert!(refused.to_string().contains("its own purpose alone"));
        }
    }

    /// Verifies: REQ-TPM-35. Technique: partition. Oracle: specification.
    /// A TLS key's holder refuses another purpose's operation, a CSR or a
    /// boot's start among them, as no TLS key's.
    #[test]
    fn another_purpose_s_operation_is_no_tls_key_s() {
        let start = Request::SignBootStart {
            kept: vec![1],
            start: BootStart {
                boot: [0; 16],
                count: 1,
                epoch_key: Vec::new(),
            },
        };
        let refused = signed(
            Purpose::JournalAnchor,
            &start,
            SignatureDigest::Sha384,
            &Exceptions::none(),
        )
        .expect_err("refused");
        assert_eq!(refused, Refused::Untls(Operation::SignBootStart));
        assert!(refused.to_string().contains("no operation of a TLS key"));
    }

    /// Verifies: REQ-TPM-36. Technique: partition. Oracle: specification
    /// (Q-412, D-20261227-2253-12). TLS 1.2's form is signed toward a
    /// server its exception names alone, over a client's handshake alone.
    #[test]
    fn tls_1_2_is_signed_under_its_server_s_declared_exception_alone() {
        let declared = excepting("radius.example");
        let messages = handshake();
        let made = signed(
            Purpose::EapTlsClient,
            &twelve("radius.example", messages.clone()),
            SignatureDigest::Sha256,
            &declared,
        )
        .expect("signed");
        assert_eq!(
            made,
            Signed {
                digest: SignatureDigest::Sha384,
                content: messages
            }
        );
        let refused = signed(
            Purpose::EapTlsClient,
            &twelve("other.example", handshake_with(&["other.example"])),
            SignatureDigest::Sha256,
            &declared,
        )
        .expect_err("refused");
        assert_eq!(
            refused,
            Refused::Unexcepted {
                server: "other.example".to_owned()
            }
        );
        let said = refused.to_string();
        assert!(said.contains("`server: other.example` with `allows: tls_1_2` (Q-412)"));
        assert!(said.contains("/etc/atomos/cryptographic-exceptions"));
        let classical = Exceptions::of(&[DeclaredException {
            named: Named::Server("radius.example".to_owned()),
            allows: Allowance::ClassicalKeyAgreement,
        }]);
        assert!(matches!(
            signed(
                Purpose::EapTlsClient,
                &twelve("radius.example", handshake()),
                SignatureDigest::Sha256,
                &classical
            ),
            Err(Refused::Unexcepted { .. })
        ));
        let mut unframed = handshake();
        unframed.extend(message(20));
        assert_eq!(
            signed(
                Purpose::EapTlsClient,
                &twelve("radius.example", unframed),
                SignatureDigest::Sha256,
                &declared
            ),
            Err(Refused::Unformed(Unformed::Framing(
                "a message after the ClientKeyExchange"
            )))
        );
    }

    /// Verifies: REQ-TPM-36. Technique: partition. Oracle: specification
    /// (RFC 5246 section 7.4.8; Q-412). An asker admitted to an EAP-TLS key
    /// that claims an excepted server's name for a handshake with another
    /// server is refused: the exception holds for the server whose
    /// certificate the signed handshake carries, never for the name asked.
    #[test]
    fn an_excepted_name_claimed_for_another_server_s_handshake_is_refused() {
        let declared = excepting("radius.example");
        let refused = signed(
            Purpose::EapTlsClient,
            &twelve("radius.example", handshake_with(&["other.example"])),
            SignatureDigest::Sha256,
            &declared,
        )
        .expect_err("refused");
        assert_eq!(
            refused,
            Refused::Unnamed {
                server: "radius.example".to_owned(),
                names: vec!["other.example".to_owned()],
            }
        );
        assert!(
            refused
                .to_string()
                .contains("an exception holds for the server the handshake shows alone")
        );
        // The name asked is held case-blind, and among the certificate's
        // names.
        let messages = handshake_with(&["backup.example", "RADIUS.example"]);
        assert_eq!(
            signed(
                Purpose::EapTlsClient,
                &twelve("radius.example", messages.clone()),
                SignatureDigest::Sha256,
                &declared,
            ),
            Ok(Signed {
                digest: SignatureDigest::Sha384,
                content: messages
            })
        );
        // A handshake with no certificate of the server's names none.
        let anonymous: Vec<u8> = [1, 2, 13, 14, 11, 16]
            .into_iter()
            .flat_map(message)
            .collect();
        assert_eq!(
            signed(
                Purpose::EapTlsClient,
                &twelve("radius.example", anonymous),
                SignatureDigest::Sha256,
                &declared,
            ),
            Err(Refused::Unformed(Unformed::Framing(
                "no Certificate of the server's before its ServerHelloDone"
            )))
        );
        // A certificate that is none is refused, not read as a name.
        let unread: Vec<u8> = [
            message(1),
            message(2),
            [&[11_u8][..], &lengthed(&lengthed(&lengthed(&[0x30, 0])))].concat(),
            message(13),
            message(14),
            message(11),
            message(16),
        ]
        .concat();
        assert!(matches!(
            signed(
                Purpose::EapTlsClient,
                &twelve("radius.example", unread),
                SignatureDigest::Sha256,
                &declared,
            ),
            Err(Refused::Uncertified(_))
        ));
    }
}
