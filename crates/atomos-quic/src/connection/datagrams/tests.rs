// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/datagrams.rs, under the
// MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Changed for atomos as decision 0382 records: every test
// names what it verifies.

//! The tests of the datagram buffers: room made for a new datagram by
//! dropping the oldest, each datagram's own size counted, no overflow at the
//! largest sizes, and the datagrams that no longer fit dropped; and of an
//! end that has datagrams switched off.

use std::sync::Arc;

use bytes::Bytes;

use crate::connection::datagrams::DatagramState;
use crate::frame::Datagram;
use crate::tests::pair::{Pair, endpoint_config, server_config};
use crate::{Event, TransportConfig, Unsent};

/// A datagram of `len` zero bytes.
fn datagram(len: usize) -> Datagram {
    Datagram {
        data: Bytes::from(vec![0; len]),
    }
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
///
/// Making room drops the oldest datagrams until the new one fits, each
/// datagram's own size counted beside its payload.
#[test]
fn making_space_evicts_the_oldest_datagrams_until_the_new_one_fits() {
    let mut state = DatagramState::default();
    state.outgoing.push_back(datagram(7));
    state.outgoing.push_back(datagram(2));
    state.make_space_for(4, 10 + 2 * size_of::<Datagram>());

    assert_eq!(state.outgoing.queue.len(), 1);
    assert_eq!(state.outgoing.queue[0].data.len(), 2);
    assert_eq!(state.outgoing.payload_bytes, 2);
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: invariant.
#[test]
fn making_space_does_not_overflow_near_the_largest_buffer_size() {
    let mut state = DatagramState::default();
    state.outgoing.queue.push_back(datagram(1));
    state.outgoing.payload_bytes = usize::MAX - 1;

    state.make_space_for(2, usize::MAX);

    assert!(state.outgoing.is_empty());
    assert_eq!(state.outgoing.payload_bytes, usize::MAX - 2);
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
#[test]
fn empty_datagrams_count_their_metadata_against_the_send_buffer() {
    let mut state = DatagramState::default();
    for _ in 0..2 {
        state.outgoing.push_back(datagram(0));
    }
    let window = 2 * size_of::<Datagram>();

    assert!(!state.has_send_buffer_space(0, window));
    state.make_space_for(0, window);
    assert_eq!(state.outgoing.queue.len(), 1);
    assert!(state.has_send_buffer_space(0, window));
    state.outgoing.push_back(datagram(0));
    assert_eq!(state.outgoing.memory_used(), window);
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: invariant.
#[test]
fn the_send_buffer_space_check_does_not_overflow_at_the_largest_sizes() {
    assert!(!DatagramState::default().has_send_buffer_space(usize::MAX, usize::MAX));
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
#[test]
fn dropping_oversized_datagrams_keeps_those_exactly_at_the_limit() {
    let mut state = DatagramState::default();
    state.outgoing.push_back(datagram(10));
    state.outgoing.push_back(datagram(11));

    assert!(state.drop_oversized(10));

    assert_eq!(state.outgoing.queue.len(), 1);
    assert_eq!(state.outgoing.queue[0].data.len(), 10);
    assert_eq!(state.outgoing.payload_bytes, 10);
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// A datagram received beyond the room left drops the oldest unread ones,
/// and one beyond the whole buffer or without datagram support is refused.
#[test]
fn a_full_receive_buffer_drops_the_oldest_unread_datagrams() {
    let mut state = DatagramState::default();
    let window = Some(2 * (size_of::<Datagram>() + 4));

    assert_eq!(state.received(datagram(4), &window), Ok(true));
    assert_eq!(state.received(datagram(4), &window), Ok(false));
    assert_eq!(state.received(datagram(3), &window), Ok(false));
    assert_eq!(state.incoming.queue.len(), 2);
    assert_eq!(state.recv().map(|data| data.len()), Some(4));
    assert_eq!(state.recv().map(|data| data.len()), Some(3));

    assert!(
        state
            .received(datagram(2 * size_of::<Datagram>() + 9), &window)
            .is_err()
    );
    assert!(state.received(datagram(1), &None).is_err());
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// An end with datagrams switched off sends none (RFC 9221 section 3), and
/// its peer, which may send it none, wakes no sender of datagrams when its
/// path changes.
#[test]
fn an_end_without_datagram_support_sends_none_and_its_peer_wakes_no_sender() {
    let mut config = server_config();
    config.transport = Arc::new(TransportConfig {
        datagram_receive_buffer_size: None,
        ..TransportConfig::default()
    });
    let mut pair = Pair::new(Arc::new(endpoint_config()), config);
    let (client_handle, server_handle) = pair.connect();
    assert_eq!(
        pair.server_datagrams(server_handle)
            .send(Bytes::from_static(b"whee"), true),
        Err(Unsent::Disabled)
    );

    let client = pair.client_connection(client_handle);
    client.events.clear();
    client.datagrams.send_blocked = true;
    client.datagrams().drop_oversized();
    assert!(client.datagrams.send_blocked, "no datagram can be sent yet");
    assert!(
        !client
            .events
            .iter()
            .any(|event| matches!(event, Event::DatagramsUnblocked)),
        "no sender is woken"
    );
}
