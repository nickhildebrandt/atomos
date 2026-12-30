// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/token.rs`; its tests of the Retry token,
//! renamed for what each verifies.
//!
//! The Retry token sealed and opened, and the reset token's MAC and its
//! comparison.

use std::net::SocketAddr;

use atomos_cryptography::mac;
use atomos_secret::SecretBox;
use proptest::prelude::*;

use crate::Duration;
use crate::shared::ConnectionId;
use crate::token::{ResetToken, RetryToken};

/// The sealing key of 32 times `byte`.
fn key(byte: u8) -> atomos_secret::Key {
    SecretBox::new(Box::new([byte; 32]))
}

/// A token for 192.0.2.1:4433, its first destination ID 8 bytes of 5,
/// issued `issued` after its configuration was made.
fn token(issued: Duration) -> RetryToken {
    RetryToken {
        address: SocketAddr::from(([192, 0, 2, 1], 4433)),
        orig_dst_cid: ConnectionId::new(&[5; 8]),
        issued,
    }
}

/// Verifies: REQ-QUIC-9. Technique: partition. Oracle: specification.
#[test]
fn a_sealed_retry_token_opens_as_itself_under_its_key_alone() {
    let made = token(Duration::from_millis(1_234));
    let sealed = made.encode(&key(1)).expect("it is sealed");
    assert_eq!(RetryToken::decode(&key(1), &sealed), Some(made));
    assert_eq!(RetryToken::decode(&key(2), &sealed), None);
}

/// Verifies: REQ-QUIC-9. Technique: partition. Oracle: specification.
#[test]
fn an_ipv6_address_and_a_20_byte_id_survive_the_seal() {
    let made = RetryToken {
        address: "[2001:db8::7]:443".parse().expect("an address"),
        orig_dst_cid: ConnectionId::new(&[9; 20]),
        issued: Duration::ZERO,
    };
    let sealed = made.encode(&key(1)).expect("it is sealed");
    assert_eq!(RetryToken::decode(&key(1), &sealed), Some(made));
}

/// Verifies: REQ-QUIC-9. Technique: fault-injection. Oracle: specification.
#[test]
fn a_retry_token_with_any_byte_changed_or_cut_does_not_open() {
    let sealed = token(Duration::ZERO).encode(&key(1)).expect("it is sealed");
    for at in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[at] ^= 0x80;
        assert_eq!(RetryToken::decode(&key(1), &changed), None, "byte {at}");
        assert_eq!(
            RetryToken::decode(&key(1), &sealed[..at]),
            None,
            "cut at {at}"
        );
    }
}

/// Verifies: REQ-QUIC-9. Technique: boundary. Oracle: specification.
#[test]
fn a_retry_token_is_fresh_up_to_its_lifetime_and_not_a_millisecond_beyond() {
    let lifetime = Duration::from_secs(15);
    let issued = Duration::from_secs(100);
    let made = token(issued);
    assert!(made.is_fresh(lifetime, issued));
    assert!(made.is_fresh(lifetime, issued + lifetime));
    assert!(!made.is_fresh(lifetime, issued + lifetime + Duration::from_millis(1)));
    // A token from a time after now is no token of this configuration's.
    let before = issued
        .checked_sub(Duration::from_millis(1))
        .expect("a moment after the epoch");
    assert!(!made.is_fresh(lifetime, before));
}

/// Verifies: REQ-QUIC-10. Technique: example. Oracle: reference.
///
/// A reset token is the first 16 bytes of HMAC-SHA-256 over the ID under
/// the key -- computed apart, by Python's `hmac` module, for the key of 32
/// times 1 and the ID of 16 times 3 --, and another key or another ID
/// makes another.
#[test]
fn a_reset_token_is_the_ids_mac_under_the_key() {
    let one = mac::Key::new(&atomos_secret::Key::new(Box::new([1; 32]))).expect("a key");
    let two = mac::Key::new(&atomos_secret::Key::new(Box::new([2; 32]))).expect("a key");
    let id = ConnectionId::new(&[3; 16]);
    let token = ResetToken::new(&one, &id).expect("a token");
    let expected: [u8; 16] = hex::decode("cb06682c4ec11cadac0ec7afa563a7a3")
        .expect("hexadecimal")
        .try_into()
        .expect("16 bytes");
    assert_eq!(token, ResetToken::from(expected));
    assert_eq!(token, ResetToken::new(&one, &id).expect("a token"));
    assert_ne!(token, ResetToken::new(&two, &id).expect("a token"));
    let other = ConnectionId::new(&[4; 16]);
    assert_ne!(token, ResetToken::new(&one, &other).expect("a token"));
}

/// Verifies: REQ-QUIC-9. Technique: partition. Oracle: specification.
///
/// A token that opens under the key but names an address of a kind the
/// server never writes -- neither IPv4 (0) nor IPv6 (1) -- is no token of
/// its making, and is refused.
#[test]
fn a_sealed_token_of_an_unknown_address_kind_is_refused() {
    let key = key(1);
    // What the server seals: the address's kind, its IP address and its
    // port, the first destination ID and the issue time.
    let sealed_of_kind = |kind: u8| {
        let mut plain = vec![kind, 192, 0, 2, 1];
        plain.extend(4433_u16.to_be_bytes());
        ConnectionId::new(&[5; 8]).encode_long(&mut plain);
        super::encode_milliseconds(&mut plain, Duration::from_millis(1_234));
        atomos_cryptography::seal::seal(&key, &plain, super::ABOUT).expect("sealed")
    };
    assert_eq!(
        RetryToken::decode(&key, &sealed_of_kind(0)),
        Some(token(Duration::from_millis(1_234)))
    );
    assert_eq!(RetryToken::decode(&key, &sealed_of_kind(2)), None);
}

/// Verifies: REQ-QUIC-10. Technique: example. Oracle: specification.
///
/// A reset token's debug form withholds it: whoever holds it can end the
/// connection it names (RFC 9000 section 10.3).
#[test]
fn a_reset_tokens_debug_form_withholds_it() {
    let token = ResetToken::from([0xab; 16]);
    assert_eq!(format!("{token:?}"), "ResetToken(..)");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QUIC-1, REQ-QUIC-9. Technique: property. Oracle: specification.
    #[test]
    fn no_arbitrary_bytes_open_as_a_retry_token(
        bytes in proptest::collection::vec(any::<u8>(), 0..200)
    ) {
        prop_assert_eq!(RetryToken::decode(&key(1), &bytes), None);
    }
}
