// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/cid_generator.rs`; its test written for the one
//! generator, with atomos's own of the IDs it refuses.
//!
//! The connection IDs an endpoint issues: its own taken for its own, every
//! other refused.

use std::collections::BTreeSet;
use std::sync::Arc;

use atomos_cryptography::mac;

use crate::cid_generator::{ConnectionIdGenerator, InvalidCid, LENGTH};
use crate::shared::ConnectionId;

/// A generator under the key of 32 times `byte`.
fn generator(byte: u8) -> ConnectionIdGenerator {
    let key =
        mac::Key::new(&atomos_secret::Key::new(Box::new([byte; 32]))).expect("the key is made");
    ConnectionIdGenerator::new(Arc::new(key), None)
}

/// Verifies: REQ-QUIC-7. Technique: partition. Oracle: specification.
#[test]
fn an_endpoints_own_id_is_taken_for_its_own() {
    let generator = generator(1);
    let id = generator.generate_cid().expect("an ID is made");
    assert_eq!(id.len(), LENGTH);
    assert_eq!(generator.validate(&id), Ok(()));
}

/// Verifies: REQ-QUIC-7. Technique: partition. Oracle: specification.
#[test]
fn an_id_of_another_endpoints_key_is_refused() {
    let id = generator(1).generate_cid().expect("an ID is made");
    assert_eq!(generator(2).validate(&id), Err(InvalidCid));
}

/// Verifies: REQ-QUIC-7. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn an_id_with_any_one_bit_changed_is_refused() {
    let generator = generator(1);
    let id = generator.generate_cid().expect("an ID is made");
    for bit in 0..LENGTH * 8 {
        let mut bytes = id.to_vec();
        bytes[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            generator.validate(&ConnectionId::new(&bytes)),
            Err(InvalidCid),
            "bit {bit}"
        );
    }
}

/// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
#[test]
fn an_id_one_byte_short_or_long_or_empty_is_refused() {
    let generator = generator(1);
    let id = generator.generate_cid().expect("an ID is made");
    let mut long = id.to_vec();
    long.push(0);
    for bytes in [&id[..LENGTH - 1], &long[..], &[][..]] {
        assert_eq!(
            generator.validate(&ConnectionId::new(bytes)),
            Err(InvalidCid),
            "{} bytes",
            bytes.len()
        );
    }
}

/// Verifies: REQ-QUIC-7. Technique: property. Oracle: specification.
#[test]
fn a_thousand_ids_drawn_are_a_thousand_different_ids() {
    let generator = generator(1);
    let ids: BTreeSet<ConnectionId> = (0..1_000)
        .map(|_| generator.generate_cid().expect("an ID is made"))
        .collect();
    assert_eq!(ids.len(), 1_000);
}

/// Verifies: REQ-QUIC-7. Technique: example. Oracle: reference.
///
/// An ID of 8 bytes and the first 8 of HMAC-SHA-256 over them under the
/// key -- computed apart, by Python's `hmac` module, for the key of 32
/// times 1 and the bytes 0 to 7 -- is taken; the same 8 bytes followed by
/// the MAC's second 8 are refused.
#[test]
fn an_id_of_eight_bytes_and_their_hmac_computed_apart_is_taken() {
    let generator = generator(1);
    let mac = atomos_hexadecimal::decode::<Vec<u8>>("6f8cce5a5100dd4695a0793114b572cb")
        .expect("hexadecimal");
    let nonce: Vec<u8> = (0..8).collect();
    let taken = ConnectionId::new(&[&nonce[..], &mac[..8]].concat());
    assert_eq!(generator.validate(&taken), Ok(()));
    let refused = ConnectionId::new(&[&nonce[..], &mac[8..]].concat());
    assert_eq!(generator.validate(&refused), Err(InvalidCid));
}

/// Verifies: REQ-QUIC-7. Technique: example. Oracle: specification.
///
/// A generator's debug form says how long its IDs live and nothing of its
/// key: whoever holds the key makes IDs the endpoint takes for its own.
#[test]
fn a_generators_debug_form_shows_its_lifetime_and_withholds_its_key() {
    let key = mac::Key::new(&atomos_secret::Key::new(Box::new([1; 32]))).expect("the key is made");
    let generator = ConnectionIdGenerator::new(Arc::new(key), Some(crate::Duration::from_secs(9)));
    assert_eq!(
        format!("{generator:?}"),
        "ConnectionIdGenerator { lifetime: Some(9s), .. }"
    );
}
