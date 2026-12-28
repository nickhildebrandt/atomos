// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The transport's cryptography held to RFC 9001: a handshake that fails
//! closes with TLS's alert as a `CRYPTO_ERROR` and stays failed, the peer's
//! transport parameters are none before they came, and the limits of a
//! key are RFC 9001 section 6.6's.

use std::sync::Arc;

use atomos_cryptography::quic::{ContactKey, Failed, Link};
use atomos_secret::SecretBox;

use super::{Cryptography, Session};
use crate::{
    ConnectionId, Side, TransportError, TransportErrorCode,
    transport_parameters::TransportParameters,
};

/// The link of the contact key of 32 times 7.
fn link() -> Arc<Link> {
    let contact = ContactKey::new(SecretBox::new(Box::new([7; 32])));
    Arc::new(Link::new(&contact).expect("OpenSSL makes the link of a contact key"))
}

/// A server's session on [`link`], sending the default parameters.
fn server_session() -> Session {
    Session::new(link(), Side::Server, &TransportParameters::default())
        .expect("OpenSSL starts the server's handshake")
}

/// Verifies: REQ-QUIC-8. Technique: fault-injection. Oracle: specification.
///
/// RFC 9001 section 4.8: CRYPTO bytes that are no TLS handshake end it with
/// TLS's alert as a `CRYPTO_ERROR` (0x100 plus the alert), and a handshake
/// that failed reads nothing more: every later read fails too, as
/// `handshake_failure` (alert 40), its own alert gone with the first.
#[test]
fn crypto_bytes_that_are_no_tls_fail_the_handshake_with_a_crypto_error_for_good() {
    let mut session = server_session();
    // A ClientHello (type 1) of two bytes: too short for its version and
    // random.
    let not_tls = [0x01, 0x00, 0x00, 0x02, 0x03, 0x03];
    let first = session
        .read_handshake(&not_tls)
        .expect_err("the bytes are no ClientHello");
    assert!(
        (0..=u8::MAX).any(|alert| first.code == TransportErrorCode::crypto(alert)),
        "a CRYPTO_ERROR, not {:?}",
        first.code
    );
    assert_eq!(first.frame, None);
    let again = session
        .read_handshake(&not_tls)
        .expect_err("a failed handshake reads nothing more");
    assert_eq!(again.code, TransportErrorCode::crypto(40));
    assert!(session.is_handshaking());
}

/// Verifies: REQ-QUIC-8. Technique: decision-table. Oracle: specification.
///
/// A handshake outside the link's profile closes with the alert its failure
/// names, here `handshake_failure` (40), and one that had failed before,
/// which has none of its own, with `handshake_failure` too.
#[test]
fn a_failure_without_an_alert_of_its_own_closes_as_handshake_failure() {
    for failed in [Failed::Profile("no key exchange"), Failed::Ended] {
        let error = TransportError::from(failed);
        assert_eq!(error.code, TransportErrorCode::crypto(40));
        assert_eq!(error.reason, "the link's handshake failed");
    }
}

/// Verifies: REQ-QUIC-8. Technique: state-transition. Oracle: specification.
///
/// Before the peer's first flight came, a session has no transport
/// parameters of the peer's to give, and says so rather than an error.
#[test]
fn a_session_has_no_peer_parameters_before_its_peer_sent_them() {
    let session = server_session();
    assert_eq!(session.transport_parameters(), Ok(None));
}

/// Verifies: REQ-QUIC-8. Technique: example. Oracle: specification.
///
/// A session's debug form says its side and its handshake, and none of the
/// secrets it keeps.
#[test]
fn a_sessions_debug_form_names_its_side_and_no_secret() {
    let session = server_session();
    let shown = format!("{session:?}");
    assert!(shown.starts_with("Session {"), "{shown}");
    assert!(shown.contains("side: Server"), "{shown}");
    assert!(!shown.contains("generation"), "{shown}");
    assert!(!shown.contains("waiting"), "{shown}");
}

/// Verifies: REQ-QUIC-8. Technique: example. Oracle: specification.
///
/// RFC 9001 sections 5.3 and 6.6: Initial packets are protected with
/// `AEAD_AES_128_GCM`, which may protect 2^23 packets under one key and
/// let 2^52 fail to open before the connection ends.
#[test]
fn an_initial_keys_limits_are_those_of_aes_128_gcm() {
    let cryptography = Cryptography::new(link(), Vec::new());
    let keys = cryptography
        .initial_keys(
            cryptography.versions()[0],
            &ConnectionId::new(&[1; 8]),
            Side::Client,
        )
        .expect("the link's version has Initial keys");
    assert_eq!(keys.packet.local.confidentiality_limit(), 1 << 23);
    assert_eq!(keys.packet.local.integrity_limit(), 1 << 52);
}
