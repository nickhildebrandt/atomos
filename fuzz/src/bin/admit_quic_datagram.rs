// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QUIC-11, REQ-QUIC-12, REQ-QUIC-9, REQ-QUIC-1, REQ-QUIC-4. Technique: fuzz, property. Oracle: specification.
//!
//! A datagram at the link attestation's contact listener, before its
//! endpoint reads anything (decision 0382; D-20261224-1337, steps 0 to 6):
//! any bytes from anywhere, through `atomos-quic`'s pre-filter in front of
//! an answering end of the project whose contact key is 32 bytes of 7.
//! Never a panic; what it lets through as an attempt is a long header
//! Initial of the link's version in a datagram of at least 1,200 bytes,
//! whose payload opened -- which no input forges without the contact key
//! --, and the transport, handed the same datagram, answers it with a
//! Retry no larger than the datagram, or with nothing -- never with any
//! other answer. Then the same bytes as a keyholder's frames: a keyholder's
//! first Initial, of padding alone, is answered with a Retry, and its
//! second, carrying the Retry's token to the Retry's ID and the input as
//! its payload, is never answered with a second Retry nor taken as a live
//! connection's; an attempt it opens is driven on, through the endpoint's
//! `Endpoint::handle`, and is alive within its limits -- what it holds of
//! the frames within its bounds (decision 0382 item 7): the CRYPTO data of
//! each space, the Initial's the frames fill among them, each within its
//! own bound for the cryptographic buffer, and each of its streams'
//! receiving halves within its own -- never one space or half holding into
//! the room another leaves -- or closed with
//! a transport error RFC 9000 names, never `INTERNAL_ERROR`; the endpoint
//! keeps no connection for a stranger's datagram and at most the one for
//! the keyholder's attempt, so that each input's tables stay bounded and
//! memory over a run with them, each input's transport its own.
//!
//! Checksums: the AEAD tag of the Initial's packet protection, under keys
//! the link's version and the destination ID derive, which the pre-filter
//! checks before the endpoint reads a frame (REQ-QUIC-11's open), applied
//! by `sealed_initial`, the target's sealing under the Initial keys of its
//! own contact key's version, public to whoever knows the destination ID;
//! the Retry's tag and token are the transport's own, answered to the
//! first Initial and carried back as a keyholder carries them; the datagram
//! as it came keeps the path on which the pre-filter's check itself is
//! read.

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::time::Instant;

use atomos_cryptography::quic::{ContactKey, Link, Side, Version};
use atomos_quic::crypto::Cryptography;
use atomos_quic::harness::{held, named};
use atomos_quic::link::{Received, Transport};
use atomos_quic::prefilter::{Admission, Budgets, Prefilter, Rate};
use atomos_quic::{Event, Lost};
use atomos_secret::SecretBox;
use bytes::BytesMut;

/// The contact key of the project the answering end belongs to.
fn contact() -> ContactKey {
    ContactKey::new(SecretBox::new(Box::new([7; 32])))
}

/// Budgets no input of one run meets.
fn wide() -> Budgets {
    let many = NonZeroU32::MAX;
    let rate = Rate {
        per_second: many,
        burst: many,
    };
    Budgets {
        per_source: rate,
        overall: rate,
        sources: NonZeroUsize::MAX,
        first_destinations: NonZeroUsize::MAX,
    }
}

/// The length of a long header's length field, as the Initial writes it:
/// a variable-length integer of two bytes.
fn two_byte_length(value: usize) -> Option<[u8; 2]> {
    let value = u16::try_from(value).ok().filter(|value| *value < 1 << 14)?;
    Some((value | 0x4000).to_be_bytes())
}

/// A starting end's Initial of `version` to `destination` from `source`,
/// carrying `token` and as much of `payload` as one datagram of 1,200 bytes
/// holds, padded to it, its packet number 1: sealed under the Initial keys
/// `version` derives for `destination` and its header protected, as a
/// keyholder seals it. `None` where the header alone fills the datagram.
fn sealed_initial(
    version: &Version,
    destination: &[u8],
    source: &[u8],
    token: &[u8],
    payload: &[u8],
) -> Option<Vec<u8>> {
    const DATAGRAM: usize = 1_200;
    const NUMBER: usize = 4;
    const TAG: usize = 16;
    let mut header = vec![0xc3];
    header.extend_from_slice(&version.number().to_be_bytes());
    header.push(u8::try_from(destination.len()).ok()?);
    header.extend_from_slice(destination);
    header.push(u8::try_from(source.len()).ok()?);
    header.extend_from_slice(source);
    header.extend_from_slice(&two_byte_length(token.len())?);
    header.extend_from_slice(token);
    let room = DATAGRAM.checked_sub(header.len() + 2 + NUMBER + TAG)?;
    let mut plain = payload[..payload.len().min(room)].to_vec();
    plain.resize(room, 0);
    header.extend_from_slice(&two_byte_length(NUMBER + room + TAG)?);
    let number_at = header.len();
    header.extend_from_slice(&[0, 0, 0, 1]);
    let keys = version.initial_keys(destination, Side::Server).ok()?;
    let tag = keys.remote.packet.seal(1, &header, &mut plain).ok()?;
    let mut packet = header;
    packet.extend_from_slice(&plain);
    packet.extend_from_slice(&tag);
    keys.remote.header.protect(number_at, &mut packet).ok()?;
    Some(packet)
}

/// The Retry's source ID and token, read from the Retry the transport
/// answered with: its first byte and version, the destination ID behind its
/// length, the source ID behind its length, the token, and the tag of 16
/// bytes that ends it.
fn retry_fields(retry: &[u8]) -> Option<(&[u8], &[u8])> {
    let destination = usize::from(*retry.get(5)?);
    let at = 6 + destination;
    let source = usize::from(*retry.get(at)?);
    let identifier = retry.get(at + 1..at + 1 + source)?;
    let token = retry.get(at + 1 + source..retry.len().checked_sub(16)?)?;
    Some((identifier, token))
}

/// The datagram as it came, through the pre-filter and the transport.
fn as_it_came(crypto: &Cryptography, data: &[u8]) {
    let budgets = wide();
    let now = Instant::now();
    let Ok(mut transport) = Transport::new(crypto, budgets, now) else {
        return;
    };
    let mut prefilter = Prefilter::new(crypto.clone(), budgets);
    let from = SocketAddr::from(([192, 0, 2, 1], 40_000));
    let admitted = prefilter.admit(transport.endpoint(), now, from, None, data);
    if admitted == Ok(Admission::Initial) {
        assert!(data.len() >= 1_200, "an attempt shorter than 1,200 bytes");
        assert_eq!(
            data[0] & 0xb0,
            0x80,
            "an attempt that is no long header Initial"
        );
    }
    let mut answer = Vec::new();
    let received = transport.receive(now, from, None, None, BytesMut::from(data), &mut answer);
    match received {
        Received::Retried(transmit) => {
            assert!(
                transmit.size <= data.len(),
                "a Retry larger than its datagram"
            );
        }
        Received::Answered(_) => panic!("an answer to a datagram that is no Retry"),
        Received::Dropped(_) | Received::Ignored => {}
        Received::Event(..) | Received::Accepted(..) => {
            panic!("a stranger's datagram reached a connection")
        }
    }
    assert_eq!(
        transport.endpoint().open_connections(),
        0,
        "a connection kept for a stranger"
    );
}

/// The bytes as the frames of a keyholder's second Initial, behind the
/// pre-filter's open and the Retry.
fn as_a_keyholders_frames(crypto: &Cryptography, version: &Version, data: &[u8]) {
    let now = Instant::now();
    let Ok(mut transport) = Transport::new(crypto, wide(), now) else {
        return;
    };
    let from = SocketAddr::from(([192, 0, 2, 7], 40_007));
    let (destination, source) = ([0x11; 8], [0x22; 8]);
    let first = sealed_initial(version, &destination, &source, &[], &[])
        .expect("a first Initial of padding seals");
    let mut answer = Vec::new();
    let Received::Retried(retry) = transport.receive(
        now,
        from,
        None,
        None,
        BytesMut::from(&first[..]),
        &mut answer,
    ) else {
        panic!("a keyholder's first Initial without a token not retried");
    };
    answer.truncate(retry.size);
    let (identifier, token) = retry_fields(&answer).expect("the transport's Retry reads");
    let Some(second) = sealed_initial(version, identifier, &source, token, data) else {
        return;
    };
    let mut answer = Vec::new();
    match transport.receive(
        now,
        from,
        None,
        None,
        BytesMut::from(&second[..]),
        &mut answer,
    ) {
        Received::Retried(_) => panic!("a second Retry to an Initial carrying the first's token"),
        Received::Event(..) => panic!("an attempt taken as a live connection's"),
        Received::Accepted(_, mut connection) => {
            // What the attempt answers, at most as many datagrams as its
            // first flight takes.
            let mut buffer = Vec::new();
            for _ in 0..8 {
                if connection.poll_transmit(now, 1, &mut buffer).is_none() {
                    break;
                }
                buffer.clear();
            }
            while let Some(event) = connection.poll() {
                if let Event::ConnectionLost {
                    reason: Lost::TransportError(error),
                } = event
                {
                    assert!(named(error.code), "an attempt closed with {:?}", error.code);
                }
            }
            let holds = held(&connection);
            assert!(
                holds.within(),
                "an attempt holds past its bounds: {holds:?}"
            );
        }
        Received::Answered(_) | Received::Dropped(_) | Received::Ignored => {}
    }
    assert!(
        transport.endpoint().open_connections() <= 1,
        "more connections than the keyholder's one attempt"
    );
}

fn exercise(data: &[u8]) {
    let contact = contact();
    let Ok(link) = Link::new(&contact) else {
        return;
    };
    let version = contact.version().expect("the project's version");
    let crypto = Cryptography::new(Arc::new(link), Vec::new());
    as_it_came(&crypto, data);
    as_a_keyholders_frames(&crypto, &version, data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
