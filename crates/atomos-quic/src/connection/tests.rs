// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/mod.rs`; its tests renamed for what
//! each verifies.
//!
//! The tests of a connection's own state and of what a peer and the network
//! may do to it: the idle timeout the two ends' transport parameters
//! negotiate (RFC 9000 section 10.1); a peer's frames and packets that break
//! RFC 9000 and RFC 9001, each written and protected as that peer would send
//! it; the handshake's packets from elsewhere or out of turn; the keys and
//! their limits; migration; loss recovery and transmission; and the local
//! connection IDs' lifetimes. The end-to-end tests that need no more than an
//! application sees are the crate's (`crate::tests`).

mod idle_timeout {
    use crate::{VarInt, connection::negotiate_max_idle_timeout};

    /// Verifies: REQ-QUIC-5. Technique: decision-table. Oracle: specification.
    /// RFC 9000 section 10.1: each end's `max_idle_timeout` in
    /// milliseconds, 0 or absent for none; the timeout is the smaller of
    /// the two that are set, none where neither is, whichever end says
    /// which.
    #[test]
    fn the_idle_timeout_is_the_smaller_of_those_set_and_none_where_neither_is() {
        let rules = [
            (None, None, None),
            (None, Some(VarInt(0)), None),
            (None, Some(VarInt(2)), Some(2)),
            (Some(VarInt(0)), Some(VarInt(0)), None),
            (Some(VarInt(2)), Some(VarInt(0)), Some(2)),
            (Some(VarInt(1)), Some(VarInt(4)), Some(1)),
        ];

        for (left, right, milliseconds) in rules {
            for (local, remote) in [(left, right), (right, left)] {
                assert_eq!(
                    negotiate_max_idle_timeout(local, remote).map(|timeout| timeout.as_millis()),
                    milliseconds,
                    "{local:?} and {remote:?}"
                );
            }
        }
    }
}

/// What the tests below share: a pair connected, packets of any frames a
/// peer may send -- protected under its keys, as a peer that breaks the
/// protocol would protect them -- put on the network, and the reason a
/// connection was lost.
mod support {
    use std::{iter, net::SocketAddr};

    use bytes::BytesMut;

    use crate::{
        ConnectionHandle, Event, FixedLengthConnectionIdParser, Instant, Lost, PartialDecode,
        TransportErrorCode, VarInt, cid_generator,
        coding::WriteCoded,
        connection::{Connection, timer::Timer},
        frame::FrameType,
        packet::SpaceId,
        tests::pair::{Pair, TestEndpoint, version},
    };

    /// A client and a server connected, all the handshake left to send
    /// delivered.
    pub(super) fn connected() -> (Pair, ConnectionHandle, ConnectionHandle) {
        let mut pair = Pair::default();
        let (client, server) = pair.connect();
        pair.drive();
        (pair, client, server)
    }

    /// [`connected`], the client between two key updates: free to begin
    /// the next. Either end's first key phase is drawn 10 to 999 packets
    /// long (`Connection::new`), so the handshake may already have updated
    /// the keys, and until the old ones are dropped no next update begins
    /// (RFC 9001 section 6.5). So the client updates them where the
    /// handshake did not, has the update acknowledged under the new keys,
    /// and drops the old ones when their time is out.
    pub(super) fn connected_between_key_updates() -> (Pair, ConnectionHandle, ConnectionHandle) {
        let (mut pair, client, server) = connected();
        let connection = pair.client_connection(client);
        connection.force_key_update();
        connection.ping();
        pair.drive();
        // Where the handshake's update was acknowledged just before, its
        // old keys may have been dropped on the way already.
        if let Some(discard) = pair.client_connection(client).timers.get(Timer::KeyDiscard) {
            pair.time = discard;
            pair.drive();
        }
        assert!(
            pair.client_connection(client).prev_crypto.is_none(),
            "no key update under way"
        );
        (pair, client, server)
    }

    /// One packet of `space` from `connection` carrying `frames` as they
    /// are, protected under its keys as any packet it sends; `first_byte`
    /// is laid over its first byte before the protection, as a peer that
    /// sets reserved bits lays it.
    pub(super) fn packet_with(
        connection: &mut Connection,
        now: Instant,
        space: SpaceId,
        frames: &[u8],
        first_byte: u8,
    ) -> Vec<u8> {
        connection
            .forged(now, space, frames, first_byte)
            .expect("the packet is protected")
    }

    /// One packet of `space` from `connection` carrying `frames`.
    pub(super) fn packet(
        connection: &mut Connection,
        now: Instant,
        space: SpaceId,
        frames: &[u8],
    ) -> Vec<u8> {
        packet_with(connection, now, space, frames, 0)
    }

    /// Puts `datagram` on its way to `end`, arriving now.
    pub(super) fn deliver(end: &mut TestEndpoint, now: Instant, datagram: &[u8]) {
        end.inbound.push_back((now, None, BytesMut::from(datagram)));
    }

    /// A frame of type `ty` whose fields are each a variable-length integer.
    pub(super) fn frame(ty: FrameType, fields: &[u64]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.write(ty);
        for field in fields {
            bytes.write_var(*field);
        }
        bytes
    }

    /// `frame` with `tail` written after it: the bytes of a field no
    /// variable-length integer holds.
    pub(super) fn followed(mut frame: Vec<u8>, tail: &[u8]) -> Vec<u8> {
        frame.extend_from_slice(tail);
        frame
    }

    /// A `NEW_CONNECTION_ID` frame of `sequence` and `retire_prior_to`, its
    /// ID and reset token made of `seed`.
    pub(super) fn new_connection_id(sequence: u64, retire_prior_to: u64, seed: u8) -> Vec<u8> {
        let mut bytes = frame(FrameType::NEW_CONNECTION_ID, &[sequence, retire_prior_to]);
        bytes.push(8);
        bytes.extend_from_slice(&[seed; 8]);
        bytes.extend_from_slice(&[seed; 16]);
        bytes
    }

    /// `frames` from the client to the server in one 1-RTT packet, both ends
    /// then driven until idle.
    pub(super) fn from_client(frames: &[u8]) -> (Pair, ConnectionHandle, ConnectionHandle) {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let datagram = packet(pair.client_connection(client), now, SpaceId::Data, frames);
        deliver(&mut pair.server, now, &datagram);
        pair.drive();
        (pair, client, server)
    }

    /// `frames` from the server to the client in one 1-RTT packet, both ends
    /// then driven until idle.
    pub(super) fn from_server(frames: &[u8]) -> (Pair, ConnectionHandle, ConnectionHandle) {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let datagram = packet(pair.server_connection(server), now, SpaceId::Data, frames);
        deliver(&mut pair.client, now, &datagram);
        pair.drive();
        (pair, client, server)
    }

    /// Why `connection` was lost, among the events it has.
    pub(super) fn lost(connection: &mut Connection) -> Option<Lost> {
        iter::from_fn(|| connection.poll()).find_map(|event| match event {
            Event::ConnectionLost { reason } => Some(reason),
            _ => None,
        })
    }

    /// Holds that `connection` was lost for a transport error of `code`.
    pub(super) fn assert_lost_for(connection: &mut Connection, code: TransportErrorCode) {
        match lost(connection) {
            Some(Lost::TransportError(error)) => {
                assert_eq!(error.code, code, "{}", atomos_error::said(&error));
            }
            other => panic!("lost for {other:?}, not {code:?}"),
        }
    }

    /// Holds that `connection`'s peer closed it with a transport close of
    /// `code`.
    pub(super) fn assert_closed_by_peer_with(
        connection: &mut Connection,
        code: TransportErrorCode,
    ) {
        match lost(connection) {
            Some(Lost::ConnectionClosed(close)) => assert_eq!(close.error_code, code),
            other => panic!("lost for {other:?}, not the peer's close of {code:?}"),
        }
    }

    /// Holds that `frames` from the client make the server close with
    /// `code`, and that the client hears the close.
    pub(super) fn assert_server_refuses(frames: &[u8], code: TransportErrorCode) {
        let (mut pair, client, server) = from_client(frames);
        assert_lost_for(pair.server_connection(server), code);
        assert_closed_by_peer_with(pair.client_connection(client), code);
    }

    /// Holds that `frames` from the server make the client close with
    /// `code`, and that the server hears the close.
    pub(super) fn assert_client_refuses(frames: &[u8], code: TransportErrorCode) {
        let (mut pair, client, server) = from_server(frames);
        assert_lost_for(pair.client_connection(client), code);
        assert_closed_by_peer_with(pair.server_connection(server), code);
    }

    /// The packets a datagram coalesces, each its own bytes, as a
    /// connection of this crate's IDs reads them.
    pub(super) fn coalesced(datagram: &[u8]) -> Vec<Vec<u8>> {
        let parser = FixedLengthConnectionIdParser::new(cid_generator::LENGTH);
        let mut packets = Vec::new();
        let mut rest = Some(BytesMut::from(datagram));
        while let Some(bytes) = rest {
            let (packet, next) =
                PartialDecode::new(bytes, &parser, &[version()], true).expect("a packet is read");
            packets.push(packet.data().to_vec());
            rest = next;
        }
        packets
    }

    /// The client has sent its first Initial and the server answered it,
    /// that answer not yet read: answers both ends' handles.
    pub(super) fn server_answered() -> (Pair, ConnectionHandle, ConnectionHandle) {
        let mut pair = Pair::default();
        let client = pair.begin_connect(crate::tests::pair::client_config());
        pair.drive_client();
        pair.drive_server();
        let server = pair.server.assert_accept();
        (pair, client, server)
    }

    /// Takes in at `end` what arrived, as from `remote`, and runs its
    /// connections, holding back what they send.
    pub(super) fn take_in(end: &mut TestEndpoint, now: Instant, remote: SocketAddr) {
        end.drive_incoming(now, remote);
        end.drive_outgoing(now);
    }

    /// A variable-length integer's value as the varint type holds it.
    pub(super) fn var(value: u64) -> VarInt {
        VarInt::from_u64(value).expect("a value a varint holds")
    }
}

/// A peer's 1-RTT frames that break RFC 9000, each refused with the error
/// the RFC names for it, and those it may send that change nothing.
mod frames {
    use super::support::{
        assert_client_refuses, assert_lost_for, assert_server_refuses, connected, deliver,
        followed, frame, from_client, from_server, new_connection_id, packet, server_answered,
        take_in,
    };
    use crate::{
        Dir, Side, StreamId, TransportErrorCode, cid_queue::CidQueue, connection::State,
        frame::FrameType, packet::SpaceId, shared::ConnectionId, tests::pair::Pair,
    };

    /// The number of a stream, as a frame carries it.
    fn stream(initiator: Side, dir: Dir, index: u64) -> u64 {
        StreamId::new(initiator, dir, index).0
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 19.13: `STREAM_DATA_BLOCKED` for a stream the
    /// receiver only sends on is a `STREAM_STATE_ERROR`.
    #[test]
    fn stream_data_blocked_for_a_send_only_stream_is_a_stream_state_error() {
        let id = stream(Side::Server, Dir::Uni, 0);
        assert_server_refuses(
            &frame(FrameType::STREAM_DATA_BLOCKED, &[id, 0]),
            TransportErrorCode::STREAM_STATE_ERROR,
        );
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 19.14: a `STREAMS_BLOCKED` limit above 2^60 is a
    /// `FRAME_ENCODING_ERROR`; at 2^60 and below, of either direction, it is
    /// counted and changes nothing.
    #[test]
    fn a_streams_blocked_limit_above_two_to_the_sixty_is_a_frame_encoding_error() {
        assert_server_refuses(
            &frame(FrameType::STREAMS_BLOCKED_BIDI, &[(1 << 60) + 1]),
            TransportErrorCode::FRAME_ENCODING_ERROR,
        );

        let mut frames = frame(FrameType::STREAMS_BLOCKED_BIDI, &[1 << 60]);
        frames.extend(frame(FrameType::STREAMS_BLOCKED_UNI, &[0]));
        let (mut pair, _, server) = from_client(&frames);
        let connection = pair.server_connection(server);
        assert!(!connection.is_closed());
        let received = connection.stats().frame_rx;
        assert_eq!(
            (received.streams_blocked_bidi, received.streams_blocked_uni),
            (1, 1)
        );
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 19.5: `STOP_SENDING` for a stream the receiver only
    /// receives on, or for one of its own it has not opened, is a
    /// `STREAM_STATE_ERROR`.
    #[test]
    fn stop_sending_for_a_receive_only_or_unopened_stream_is_a_stream_state_error() {
        for id in [
            stream(Side::Client, Dir::Uni, 0),
            stream(Side::Server, Dir::Bi, 5),
        ] {
            assert_server_refuses(
                &frame(FrameType::STOP_SENDING, &[id, 0]),
                TransportErrorCode::STREAM_STATE_ERROR,
            );
        }
    }

    /// Verifies: REQ-QUIC-1. Technique: decision-table. Oracle: specification.
    ///
    /// RFC 9000 section 19.7: a client's `NEW_TOKEN` is a
    /// `PROTOCOL_VIOLATION`, an empty one a `FRAME_ENCODING_ERROR`; a client
    /// takes a server's other tokens, counts them and stores none.
    #[test]
    fn new_token_from_a_client_or_empty_is_refused_and_otherwise_passed_over() {
        let token = followed(frame(FrameType::NEW_TOKEN, &[1]), &[0xaa]);
        assert_server_refuses(&token, TransportErrorCode::PROTOCOL_VIOLATION);
        assert_client_refuses(
            &frame(FrameType::NEW_TOKEN, &[0]),
            TransportErrorCode::FRAME_ENCODING_ERROR,
        );

        let (mut pair, client, _) = from_server(&token);
        let connection = pair.client_connection(client);
        assert!(!connection.is_closed());
        assert_eq!(connection.stats().frame_rx.new_token, 1);
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 19.20: a client's `HANDSHAKE_DONE` is a
    /// `PROTOCOL_VIOLATION`.
    #[test]
    fn handshake_done_from_a_client_is_a_protocol_violation() {
        assert_server_refuses(
            &frame(FrameType::HANDSHAKE_DONE, &[]),
            TransportErrorCode::PROTOCOL_VIOLATION,
        );
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 13.1: an ACK of a packet never sent is a
    /// `PROTOCOL_VIOLATION`.
    #[test]
    fn an_acknowledgement_of_a_packet_never_sent_is_a_protocol_violation() {
        assert_server_refuses(
            &frame(FrameType::ACK, &[1_000_000, 0, 0, 0]),
            TransportErrorCode::PROTOCOL_VIOLATION,
        );
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-6. Technique: decision-table. Oracle: specification.
    ///
    /// The ranges of an ACK in the 1-RTT space (RFC 9000 sections 13.1 and
    /// 19.3.1), against a server that skips no packet number: one naming
    /// every packet sent, from the first to the last, is taken and the
    /// connection goes on; one whose largest is the next number, never
    /// sent, is a `PROTOCOL_VIOLATION`; one whose first range reaches below
    /// packet number 0 is a `FRAME_ENCODING_ERROR` (quiche's CVE-2025-4821
    /// class, ranges never validated).
    #[test]
    fn an_acknowledgement_of_a_range_never_sent_in_the_data_space_is_refused() {
        for (past_the_last, below_nought, refused) in [
            (false, false, None),
            (true, false, Some(TransportErrorCode::PROTOCOL_VIOLATION)),
            (false, true, Some(TransportErrorCode::FRAME_ENCODING_ERROR)),
        ] {
            let mut pair = Pair::default_with_deterministic_packet_numbers();
            let (client, server) = pair.connect();
            pair.drive();
            let next = pair.server_connection(server).spaces[SpaceId::Data].next_packet_number;
            let largest = if past_the_last { next } else { next - 1 };
            let first_range = if below_nought { largest + 1 } else { largest };
            let now = pair.time;
            let ack = frame(FrameType::ACK, &[largest, 0, 0, first_range]);
            let datagram = packet(pair.client_connection(client), now, SpaceId::Data, &ack);
            deliver(&mut pair.server, now, &datagram);
            pair.drive();
            let connection = pair.server_connection(server);
            match refused {
                Some(code) => assert_lost_for(connection, code),
                None => assert!(!connection.is_closed(), "every packet sent acknowledged"),
            }
        }
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// Across spaces: during the handshake the server has sent two packets
    /// in the Initial space -- it acknowledges the two Initials the link's
    /// `ClientHello` fills -- and one in the Handshake space. A client's ACK
    /// in a Handshake packet of that one is taken; one of number 1, which
    /// the server sent in the Initial space alone, never in the Handshake
    /// space, is a `PROTOCOL_VIOLATION` (RFC 9000 sections 12.3 and 13.1;
    /// quiche's CVE-2025-4821 class: an acknowledgement held against the
    /// numbers sent in any space takes it).
    #[test]
    fn an_acknowledgement_of_a_number_sent_in_another_space_alone_is_a_protocol_violation() {
        for in_another_space in [false, true] {
            let (mut pair, client, server) = server_answered();
            // The client takes the server's flight, so that it holds the
            // Handshake keys; what it answers is held back.
            pair.drive_client();
            pair.server.inbound.clear();
            let now = pair.time;
            let spaces = &pair.server_connection(server).spaces;
            let initial = spaces[SpaceId::Initial].next_packet_number;
            let handshake = spaces[SpaceId::Handshake].next_packet_number;
            assert_eq!((initial, handshake), (2, 1), "the numbers the server sent");
            let largest = u64::from(in_another_space);
            let ack = frame(FrameType::ACK, &[largest, 0, 0, 0]);
            let datagram = packet(
                pair.client_connection(client),
                now,
                SpaceId::Handshake,
                &ack,
            );
            deliver(&mut pair.server, now, &datagram);
            take_in(&mut pair.server, now, pair.client.address);
            let connection = pair.server_connection(server);
            if in_another_space {
                assert_lost_for(connection, TransportErrorCode::PROTOCOL_VIOLATION);
            } else {
                assert!(
                    !connection.is_closed(),
                    "the Handshake packet sent acknowledged"
                );
            }
        }
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-7. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 19.16: retiring a connection ID of a sequence number
    /// not yet issued is a `PROTOCOL_VIOLATION`.
    #[test]
    fn retiring_a_connection_id_never_issued_is_a_protocol_violation() {
        assert_server_refuses(
            &frame(FrameType::RETIRE_CONNECTION_ID, &[1_000]),
            TransportErrorCode::PROTOCOL_VIOLATION,
        );
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-7. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 5.1.1: connection IDs beyond the limit the receiver
    /// gave are a `CONNECTION_ID_LIMIT_ERROR`.
    #[test]
    fn a_connection_id_beyond_the_limit_is_a_connection_id_limit_error() {
        assert_client_refuses(
            &new_connection_id(100, 0, 1),
            TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
        );
    }

    /// Verifies: REQ-QUIC-7. Technique: state-transition. Oracle: specification.
    ///
    /// RFC 9000 section 19.15: a `NEW_CONNECTION_ID` of a sequence number
    /// already retired is answered by retiring it again, and the connection
    /// goes on.
    #[test]
    fn a_connection_id_already_retired_is_retired_again() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        pair.server_connection(server).rotate_local_cid(1, now);
        pair.drive();
        let retired = pair
            .client_connection(client)
            .stats()
            .frame_tx
            .retire_connection_id;

        let now = pair.time;
        let datagram = packet(
            pair.server_connection(server),
            now,
            SpaceId::Data,
            &new_connection_id(0, 0, 3),
        );
        deliver(&mut pair.client, now, &datagram);
        pair.drive();
        let connection = pair.client_connection(client);
        assert!(!connection.is_closed());
        assert_eq!(
            connection.stats().frame_tx.retire_connection_id,
            retired + 1
        );
        assert!(!pair.server_connection(server).is_closed());
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-7. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 19.15: an endpoint whose peer's IDs are empty takes
    /// a `NEW_CONNECTION_ID` as a `PROTOCOL_VIOLATION`.
    #[test]
    fn new_connection_id_to_an_end_whose_peer_has_empty_ids_is_a_protocol_violation() {
        let (mut pair, client, server) = connected();
        // A peer that uses empty IDs, as an atomos endpoint never does.
        pair.client_connection(client).rem_cids = CidQueue::new(ConnectionId::new(&[]));
        let now = pair.time;
        let datagram = packet(
            pair.server_connection(server),
            now,
            SpaceId::Data,
            &new_connection_id(1, 0, 4),
        );
        deliver(&mut pair.client, now, &datagram);
        pair.drive();
        assert_lost_for(
            pair.client_connection(client),
            TransportErrorCode::PROTOCOL_VIOLATION,
        );
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    /// Regression: RUSTSEC-2026-0340, RUSTSEC-2026-0342, RUSTSEC-2026-0343.
    ///
    /// The frames of extensions no end of atomos offers -- RFC 9221's
    /// DATAGRAM (types 0x30 and 0x31), the acknowledgement frequency
    /// draft's `ACK_FREQUENCY` (0xaf) and `IMMEDIATE_ACK` (0x1f) -- are of
    /// types unknown to it, each a `FRAME_ENCODING_ERROR` (RFC 9000 section
    /// 12.4).
    #[test]
    fn a_frame_of_an_extension_not_offered_is_a_frame_encoding_error() {
        let frames: [&[u8]; 4] = [
            &[0x30, 7],
            &[0x31, 1, 7],
            &[0x40, 0xaf, 0, 2, 0x40, 25, 1],
            &[0x1f],
        ];
        for frames in frames {
            let (mut pair, _, server) = from_client(frames);
            assert_lost_for(
                pair.server_connection(server),
                TransportErrorCode::FRAME_ENCODING_ERROR,
            );
        }
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-4. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 7.5: 1-RTT `CRYPTO` data beyond what the receiver
    /// buffers is a `CRYPTO_BUFFER_EXCEEDED`.
    #[test]
    fn one_rtt_crypto_data_beyond_the_buffer_is_crypto_buffer_exceeded() {
        let frames = followed(frame(FrameType::CRYPTO, &[1_000_000, 1]), &[0]);
        assert_server_refuses(&frames, TransportErrorCode::CRYPTO_BUFFER_EXCEEDED);
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// RFC 9000 section 10.2.1: a closing connection reads a packet only for
    /// the peer's close, passing over a frame it cannot read and answering
    /// with its own close again; the peer's close moves it to draining.
    #[test]
    fn a_closing_connection_passes_over_unreadable_frames_and_drains_on_the_peers_close() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let pings = pair.client_connection(client).stats().frame_rx.ping;
        pair.client_connection(client)
            .close(now, 7u32.into(), bytes::Bytes::new());
        // The close goes, and is lost.
        pair.client.drive_outgoing(now);
        pair.client.outbound.clear();
        assert!(!pair.client_connection(client).close);

        // A PING, then a frame of a type no one defined.
        let unknown = followed(frame(FrameType::PING, &[]), &[0x21]);
        let datagram = packet(pair.server_connection(server), now, SpaceId::Data, &unknown);
        deliver(&mut pair.client, now, &datagram);
        take_in(&mut pair.client, now, pair.server.address);
        assert_eq!(pair.client.outbound.len(), 1, "the close is sent again");
        let connection = pair.client_connection(client);
        assert!(matches!(connection.state, State::Closed(_)));
        assert_eq!(connection.stats().frame_rx.ping, pings + 1);

        let close = frame(FrameType::CONNECTION_CLOSE, &[0, 0, 0]);
        let datagram = packet(pair.server_connection(server), now, SpaceId::Data, &close);
        deliver(&mut pair.client, now, &datagram);
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert!(matches!(connection.state, State::Draining));
    }

    /// Verifies: REQ-QUIC-14. Technique: decision-table. Oracle: specification.
    ///
    /// RFC 9000 section 9.2.1: a `PATH_CHALLENGE` on the path in use is
    /// answered with a `PATH_RESPONSE` and a non-probing frame, a `PING`.
    #[test]
    fn an_on_path_challenge_is_answered_with_a_path_response_and_a_ping() {
        let (mut pair, client, server) = connected();
        let before = pair.server_connection(server).stats().frame_tx;
        let now = pair.time;
        let challenge = followed(frame(FrameType::PATH_CHALLENGE, &[]), &[7; 8]);
        let datagram = packet(
            pair.client_connection(client),
            now,
            SpaceId::Data,
            &challenge,
        );
        deliver(&mut pair.server, now, &datagram);
        pair.drive();
        let after = pair.server_connection(server).stats().frame_tx;
        assert_eq!(after.path_response - before.path_response, 1);
        assert_eq!(after.ping - before.ping, 1);
    }

    /// Verifies: REQ-QUIC-14. Technique: partition. Oracle: specification.
    ///
    /// A `PATH_RESPONSE` whose token was never asked for validates nothing
    /// and changes nothing (RFC 9000 section 8.2.3).
    #[test]
    fn a_path_response_to_no_challenge_changes_nothing() {
        let response = followed(frame(FrameType::PATH_RESPONSE, &[]), &[9; 8]);
        let (mut pair, _, server) = from_client(&response);
        let connection = pair.server_connection(server);
        assert!(!connection.is_closed());
        assert!(connection.path.challenge.is_none());
        assert_eq!(connection.stats().frame_rx.path_response, 1);
    }
}

/// The handshake's packets a peer may get wrong or the network may bring
/// from elsewhere, each dropped or refused as RFC 9000 says, and the
/// handshake completing where it should.
mod handshake {
    use std::{
        mem,
        net::{Ipv6Addr, SocketAddr},
    };

    use bytes::Bytes;

    use super::support::{
        assert_lost_for, coalesced, deliver, followed, frame, packet, server_answered, take_in,
    };
    use crate::{
        ConnectionHandle, ConnectionId, Lost, TransportErrorCode,
        connection::{ConnectionSide, State, timer::Timer},
        frame::FrameType,
        packet::SpaceId,
        tests::pair::{Pair, client_config, validate_incoming, version},
        transport_parameters::TransportParameters,
    };

    /// An address no end of a test is at.
    fn elsewhere() -> SocketAddr {
        SocketAddr::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9).into(), 9)
    }

    /// Both ends' handshakes complete once the pair runs on.
    fn assert_completes(pair: &mut Pair, client: ConnectionHandle, server: ConnectionHandle) {
        pair.drive();
        pair.finish_connect(client, server);
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-13. Technique: fault-injection. Oracle: specification.
    ///
    /// Bytes after a client's first Initial that are no packet are dropped
    /// (RFC 9000 section 12.2), counted all the same towards what the
    /// server may send back (section 8.1), and the handshake completes.
    #[test]
    fn bytes_after_a_first_initial_that_are_no_packet_are_dropped_but_counted() {
        // What the server counts for a client's hello with `extra` bytes
        // after its first Initial; each handshake completes.
        let received = |extra: usize| {
            let mut pair = Pair::default();
            let client = pair.begin_connect(client_config());
            pair.drive_client();
            let (time, ecn, mut datagram) = pair.server.inbound.pop_front().expect("an Initial");
            datagram.resize(datagram.len() + extra, 0);
            pair.server.inbound.push_front((time, ecn, datagram));
            let now = pair.time;
            take_in(&mut pair.server, now, pair.client.address);
            let server = pair.server.assert_accept();
            let received = pair.server_connection(server).total_recvd();
            assert_completes(&mut pair, client, server);
            received
        };
        assert_eq!(received(8), received(0) + 8);
    }

    /// Verifies: REQ-QUIC-4. Technique: boundary. Oracle: invariant.
    ///
    /// A client's Initial whose CRYPTO data lies past a gap, within the
    /// cryptographic buffer, leaves it held in the Initial space; what the
    /// server holds of what its peer sent counts it, within its bound --
    /// each space's CRYPTO data, not the 1-RTT space's alone
    /// (`Connection::held`, the fuzz targets' oracle) -- and holds each
    /// space to its own bound: the Initial space filled past it is over,
    /// though the sum of the three spaces' bounds covers it.
    #[test]
    fn what_a_connection_holds_counts_the_initial_spaces_crypto_data() {
        let mut pair = Pair::default();
        let client = pair.begin_connect(client_config());
        pair.drive_client();
        pair.server.inbound.clear();
        let now = pair.time;
        let gapped = followed(frame(FrameType::CRYPTO, &[8_000, 100]), &[0x16; 100]);
        let datagram = packet(
            pair.client_connection(client),
            now,
            SpaceId::Initial,
            &gapped,
        );
        deliver(&mut pair.server, now, &datagram);
        take_in(&mut pair.server, now, pair.client.address);
        let server = pair.server.assert_accept();
        let connection = pair.server_connection(server);
        let initial = connection.spaces[SpaceId::Initial].crypto_stream.held();
        assert!(initial >= 100, "the Initial space holds {initial} bytes");
        let held = connection.held();
        assert!(
            held.bytes >= initial,
            "{held:?} counts the Initial space's {initial} bytes"
        );
        assert_eq!(held.over, 0, "{held:?}");
        assert!(held.within(), "{held:?}");

        // Past the buffer, as only a broken check would let it, so filled
        // here directly: a byte in each next block until the Initial space
        // holds more than its own bound, which the three spaces' bounds
        // summed still cover.
        let window = u64::try_from(connection.config.crypto_buffer_size).expect("a buffer's size");
        let crypto = &mut connection.spaces[SpaceId::Initial].crypto_stream;
        let mut offset = window;
        while crypto.held() <= crypto.bound(window) {
            crypto.insert(offset, &[0x16]);
            offset += 4_096;
        }
        let held = connection.held();
        assert!(
            held.bytes <= held.bytes_bound,
            "{held:?}: the sums alone pass"
        );
        assert_eq!(held.over, 1, "{held:?}");
        assert!(!held.within(), "{held:?}");
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-14. Technique: fault-injection. Oracle: specification.
    ///
    /// A server whose handshake runs drops its client's packets from
    /// another address, and completes once they come from the first.
    #[test]
    fn a_handshaking_server_drops_its_clients_packets_from_another_address() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        let flight = mem::take(&mut pair.client.outbound);
        for (_, datagram) in &flight {
            deliver(&mut pair.server, now, datagram);
        }
        take_in(&mut pair.server, now, elsewhere());
        assert!(pair.server_connection(server).is_handshaking());
        pair.client.outbound = flight;
        assert_completes(&mut pair, client, server);
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-5. Technique: fault-injection. Oracle: specification.
    ///
    /// A client drops a datagram for its connection from an address other
    /// than its server's: a client never moves to another path (RFC 9000
    /// section 9).
    #[test]
    fn a_client_drops_datagrams_from_an_address_other_than_its_servers() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        take_in(&mut pair.client, now, elsewhere());
        let connection = pair.client_connection(client);
        assert!(connection.is_handshaking());
        assert_eq!(connection.stats().udp_rx.datagrams, 0);
        take_in(&mut pair.client, now, pair.server.address);
        assert_completes(&mut pair, client, server);
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary-value. Oracle: specification.
    ///
    /// A client keeps at most four packets that arrived before their keys
    /// (quinn 3d5ea8ee, after 0.11.19): the server's second datagram, its
    /// Handshake packet ahead of the Initial that brings the keys, arrives
    /// five times and four of its copies are kept; the first datagram
    /// brings the keys, every copy kept is handled, and the handshake
    /// completes.
    #[test]
    fn a_client_keeps_at_most_four_packets_ahead_of_their_keys() {
        let (mut pair, client, server) = server_answered();
        let flight: Vec<_> = pair.client.inbound.drain(..).collect();
        let [(_, _, first), (_, _, second)] = &flight[..] else {
            panic!(
                "the server's first flight is two datagrams: {}",
                flight.len()
            );
        };
        let now = pair.time;
        for _ in 0..5 {
            deliver(&mut pair.client, now, second);
        }
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert!(connection.is_handshaking());
        assert_eq!(connection.packets_ahead_of_keys.len(), 4);

        deliver(&mut pair.client, now, first);
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert!(connection.packets_ahead_of_keys.is_empty());
        assert_completes(&mut pair, client, server);
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-5. Technique: fault-injection. Oracle: specification.
    ///
    /// A 1-RTT packet that reaches a server before its handshake is complete
    /// is dropped unacknowledged, and the handshake then completes.
    #[test]
    fn a_one_rtt_packet_before_the_servers_handshake_completes_is_dropped_unacknowledged() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        let flight = mem::take(&mut pair.client.outbound);
        let ping = frame(FrameType::PING, &[]);
        let datagram = packet(pair.client_connection(client), now, SpaceId::Data, &ping);
        deliver(&mut pair.server, now, &datagram);
        take_in(&mut pair.server, now, pair.client.address);
        let connection = pair.server_connection(server);
        assert!(connection.is_handshaking());
        // Its 1-RTT keys come only with its handshake's completion.
        assert!(connection.spaces[SpaceId::Data].crypto.is_none());
        assert_eq!(connection.stats().frame_rx.ping, 0);
        assert!(
            connection.spaces[SpaceId::Data]
                .pending_acks
                .ranges()
                .is_empty()
        );
        pair.client.outbound = flight;
        assert_completes(&mut pair, client, server);
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-9. Technique: decision-table. Oracle: specification.
    ///
    /// A server's handshake drops, without acting on its frames, an Initial
    /// whose token is not the first Initial's (RFC 9000 section 17.2.5.3),
    /// and Initial and Handshake packets whose source ID is not the one the
    /// client began with (section 7.2); the handshake then completes.
    #[test]
    fn a_server_drops_initials_of_another_token_and_packets_of_another_source_id() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        let ping = frame(FrameType::PING, &[]);
        let other_id = ConnectionId::new(&[5; 16]);

        let connection = pair.client_connection(client);
        connection.side = ConnectionSide::Client {
            token: Bytes::from_static(b"forged"),
        };
        let forged_token = packet(connection, now, SpaceId::Initial, &ping);
        connection.side = ConnectionSide::Client {
            token: Bytes::new(),
        };
        let own_id = mem::replace(&mut connection.handshake_cid, other_id);
        let other_source = packet(connection, now, SpaceId::Initial, &ping);
        pair.client_connection(client).handshake_cid = own_id;
        for datagram in [forged_token, other_source] {
            deliver(&mut pair.server, now, &datagram);
        }
        take_in(&mut pair.server, now, pair.client.address);
        assert_eq!(pair.server_connection(server).stats().frame_rx.ping, 0);

        take_in(&mut pair.client, now, pair.server.address);
        let flight = mem::take(&mut pair.client.outbound);
        let connection = pair.client_connection(client);
        let own_id = mem::replace(&mut connection.handshake_cid, other_id);
        let other_source = packet(connection, now, SpaceId::Handshake, &ping);
        pair.client_connection(client).handshake_cid = own_id;
        deliver(&mut pair.server, now, &other_source);
        take_in(&mut pair.server, now, pair.client.address);
        let connection = pair.server_connection(server);
        assert_eq!(connection.stats().frame_rx.ping, 0);
        assert!(connection.is_handshaking());

        pair.client.outbound = flight;
        assert_completes(&mut pair, client, server);
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 12.4: a frame of a type an Initial may not carry is
    /// a `PROTOCOL_VIOLATION`, and so is new `CRYPTO` data at the Initial
    /// level once the server's handshake moved past it (RFC 9001 section
    /// 4.1.3).
    #[test]
    fn a_forbidden_frame_or_new_crypto_data_in_a_late_initial_is_a_protocol_violation() {
        for late_crypto in [true, false] {
            let (mut pair, client, server) = server_answered();
            let now = pair.time;
            let connection = pair.client_connection(client);
            let offset = connection.spaces[SpaceId::Initial].crypto_offset;
            let frames = if late_crypto {
                followed(frame(FrameType::CRYPTO, &[offset, 1]), &[1])
            } else {
                frame(FrameType::MAX_DATA, &[100])
            };
            let datagram = packet(connection, now, SpaceId::Initial, &frames);
            deliver(&mut pair.server, now, &datagram);
            take_in(&mut pair.server, now, pair.client.address);
            assert_lost_for(
                pair.server_connection(server),
                TransportErrorCode::PROTOCOL_VIOLATION,
            );
        }
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A client that closes as its handshake completes, its Finished lost,
    /// sends its close in every space it has keys of -- Handshake and 1-RTT
    /// (RFC 9000 section 10.2.3); the server, whose handshake still runs,
    /// takes it from the Handshake packet and drains.
    #[test]
    fn a_close_in_a_handshake_packet_drains_a_server_whose_handshake_runs() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        pair.client.outbound.clear();
        pair.client_connection(client)
            .close(now, 3u32.into(), Bytes::from_static(b"bye"));
        pair.drive();
        let reason = super::support::lost(pair.server_connection(server));
        assert!(
            matches!(&reason, Some(Lost::ConnectionClosed(close))
                if close.error_code == TransportErrorCode::APPLICATION_ERROR),
            "{reason:?}"
        );
        assert!(pair.server_connection(server).is_closed());
    }

    /// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
    ///
    /// A client that takes a Retry resets its loss recovery (RFC 9002
    /// section 6.3): its first flight lost and probed once, the Retry
    /// leaves its probe count at nought, and the handshake completes. That
    /// its congestion controller is built anew and hears no Initial
    /// settled, `congestion::tests` holds.
    #[test]
    fn a_retry_resets_the_client_s_loss_recovery() {
        let mut pair = Pair::default();
        pair.server.handle_incoming = Box::new(validate_incoming);
        let client = pair.begin_connect(client_config());
        pair.drive_client();
        pair.server.inbound.clear();
        let due = pair
            .client_connection(client)
            .timers
            .get(Timer::LossDetection)
            .expect("a probe is timed");
        pair.time = due;
        pair.drive_client();
        assert_eq!(pair.client_connection(client).pto_count, 1);

        pair.drive_server();
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert!(connection.retry_src_cid.is_some(), "the Retry was taken");
        assert_eq!(connection.pto_count, 0);

        pair.drive();
        pair.server.assert_accept();
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// A Retry, which only a server sends, coming to a server is a
    /// `PROTOCOL_VIOLATION`.
    #[test]
    fn a_retry_coming_to_a_server_is_a_protocol_violation() {
        let (mut pair, _, server) = server_answered();
        let now = pair.time;
        let destination = pair.server_connection(server).handshake_cid;
        let mut retry = vec![0xf0];
        retry.extend_from_slice(&version().to_be_bytes());
        retry.push(16);
        retry.extend_from_slice(&destination);
        retry.push(16);
        retry.extend_from_slice(&[6; 16]);
        retry.extend_from_slice(b"token");
        retry.extend_from_slice(&[0; 16]);
        deliver(&mut pair.server, now, &retry);
        take_in(&mut pair.server, now, pair.client.address);
        assert_lost_for(
            pair.server_connection(server),
            TransportErrorCode::PROTOCOL_VIOLATION,
        );
    }

    /// A Version Negotiation packet to `destination` listing `versions`.
    fn version_negotiation(destination: &[u8], versions: &[u32]) -> Vec<u8> {
        let mut packet = vec![0x80, 0, 0, 0, 0, 16];
        packet.extend_from_slice(destination);
        packet.push(16);
        packet.extend_from_slice(&[8; 16]);
        for version in versions {
            packet.extend_from_slice(&version.to_be_bytes());
        }
        packet
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-5. Technique: decision-table. Oracle: specification.
    ///
    /// RFC 9000 section 6.2: a client discards a Version Negotiation that
    /// lists the version it chose, and one that comes after any other packet
    /// it took; its handshake then completes.
    #[test]
    fn a_client_discards_version_negotiation_listing_its_version_or_coming_late() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        let destination = pair.client_connection(client).handshake_cid;
        let packets: Vec<Vec<u8>> = mem::take(&mut pair.client.inbound)
            .into_iter()
            .flat_map(|(_, _, datagram)| coalesced(&datagram))
            .collect();
        assert!(packets.len() > 1, "the flight has its Initial and more");

        deliver(
            &mut pair.client,
            now,
            &version_negotiation(&destination, &[version()]),
        );
        take_in(&mut pair.client, now, pair.server.address);
        assert!(super::support::lost(pair.client_connection(client)).is_none());

        deliver(&mut pair.client, now, &packets[0]);
        deliver(
            &mut pair.client,
            now,
            &version_negotiation(&destination, &[0x0a0a_0a0a]),
        );
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert!(connection.is_handshaking());
        assert!(super::support::lost(connection).is_none());

        for packet in &packets[1..] {
            deliver(&mut pair.client, now, packet);
        }
        assert_completes(&mut pair, client, server);
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A Version Negotiation or Retry that comes once the handshake is
    /// complete is not acted on.
    #[test]
    fn version_negotiation_after_the_handshake_is_not_acted_on() {
        let (mut pair, client, server) = super::support::connected();
        let now = pair.time;
        // To the ID the server sends to now, so that the client takes it.
        let destination = pair.server_connection(server).rem_cids.active();
        let datagrams = pair.client_connection(client).stats().udp_rx.datagrams;
        deliver(
            &mut pair.client,
            now,
            &version_negotiation(&destination, &[0x0a0a_0a0a]),
        );
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert_eq!(connection.stats().udp_rx.datagrams, datagrams + 1);
        assert!(matches!(connection.state, State::Established));
        assert!(connection.poll().is_none());
    }

    /// Verifies: REQ-QUIC-1. Technique: decision-table. Oracle: specification.
    ///
    /// RFC 9000 section 7.3: the peer's transport parameters must name the
    /// IDs the handshake used -- its first source ID, and to a client the
    /// first destination ID and the Retry's source ID -- or the handshake
    /// fails with `TRANSPORT_PARAMETER_ERROR`; parameters that name them
    /// are taken.
    #[test]
    fn transport_parameters_naming_other_connection_ids_are_a_transport_parameter_error() {
        let (mut pair, client, _) = super::support::connected();
        let connection = pair.client_connection(client);
        let other = ConnectionId::new(&[3; 16]);
        let holding = TransportParameters {
            initial_src_cid: Some(connection.orig_rem_cid),
            original_dst_cid: Some(connection.initial_dst_cid),
            retry_src_cid: connection.retry_src_cid,
            ..TransportParameters::default()
        };
        let mut wrong = [holding; 3];
        wrong[0].initial_src_cid = Some(other);
        wrong[1].original_dst_cid = Some(other);
        wrong[2].retry_src_cid = Some(other);
        for params in wrong {
            assert_eq!(
                connection
                    .handle_peer_params(params)
                    .map_err(|error| error.code),
                Err(TransportErrorCode::TRANSPORT_PARAMETER_ERROR)
            );
        }
        assert_eq!(connection.handle_peer_params(holding), Ok(()));
    }

    /// The server's flight `pair` holds for its client, packet by packet,
    /// its Initials apart from the rest.
    fn initials_and_rest(pair: &mut Pair) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        mem::take(&mut pair.client.inbound)
            .into_iter()
            .flat_map(|(_, _, datagram)| coalesced(&datagram))
            // The long header's type bits are not protected; an Initial's
            // are zero (RFC 9000 section 17.2).
            .partition(|packet| packet[0] & 0x30 == 0)
    }

    /// Verifies: REQ-QUIC-1. Technique: state-transition. Oracle: specification.
    ///
    /// A Handshake packet that leaves the client's handshake incomplete --
    /// here a server's PING before its Finished came -- is read, and the
    /// client waits for the rest; its handshake then completes.
    #[test]
    fn a_handshake_packet_that_leaves_the_handshake_incomplete_is_read_and_waited_on() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        let (initials, rest) = initials_and_rest(&mut pair);
        assert!(!rest.is_empty(), "the flight has Handshake packets");
        for packet in &initials {
            deliver(&mut pair.client, now, packet);
        }
        let ping = frame(FrameType::PING, &[]);
        let datagram = packet(
            pair.server_connection(server),
            now,
            SpaceId::Handshake,
            &ping,
        );
        deliver(&mut pair.client, now, &datagram);
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert!(connection.is_handshaking());
        assert_eq!(connection.stats().frame_rx.ping, 1);

        for packet in &rest {
            deliver(&mut pair.client, now, packet);
        }
        assert_completes(&mut pair, client, server);
    }

    /// Verifies: REQ-QUIC-1. Technique: state-transition. Oracle: specification.
    ///
    /// A server's Handshake packet that comes once the client completed its
    /// handshake -- as a probe that crossed the client's Finished -- is
    /// still read: the client keeps its Handshake keys until the handshake
    /// is confirmed (RFC 9001 section 4.9.2).
    #[test]
    fn a_handshake_packet_after_the_clients_handshake_completed_is_still_read() {
        let (mut pair, client, server) = server_answered();
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert!(matches!(connection.state, State::Established));
        let pings = connection.stats().frame_rx.ping;

        let ping = frame(FrameType::PING, &[]);
        let datagram = packet(
            pair.server_connection(server),
            now,
            SpaceId::Handshake,
            &ping,
        );
        deliver(&mut pair.client, now, &datagram);
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert_eq!(connection.stats().frame_rx.ping, pings + 1);
        assert!(!connection.is_closed());
        assert_completes(&mut pair, client, server);
    }
}

/// Packet protection and the keys (RFC 9001): reserved bits, key updates
/// a peer gets wrong, the integrity and confidentiality limits, stateless
/// resets too short to open, 0-RTT packets no end has keys for, and keys
/// or protection that could not be made (REQ-QUIC-8).
mod keys {
    use bytes::BytesMut;

    use super::support::{
        assert_lost_for, connected, connected_between_key_updates, deliver, frame, lost, packet,
        packet_with, take_in,
    };
    use crate::{
        FixedLengthConnectionIdParser, Lost, PartialDecode, TransportErrorCode, cid_generator,
        connection::{
            packet_builder::PacketBuilder, packet_crypto, randomness, timer::Timer,
            transmission::SentFrames,
        },
        frame::FrameType,
        packet::SpaceId,
        tests::pair::{
            Pair, client_config, client_config_with_deterministic_packet_numbers, version,
        },
        token::ResetToken,
    };

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 17.3.1: a packet whose reserved bits are set once
    /// its protection is off is a `PROTOCOL_VIOLATION`.
    #[test]
    fn a_packet_with_reserved_bits_set_is_a_protocol_violation() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let ping = frame(FrameType::PING, &[]);
        let datagram = packet_with(
            pair.client_connection(client),
            now,
            SpaceId::Data,
            &ping,
            0x18,
        );
        deliver(&mut pair.server, now, &datagram);
        pair.drive();
        assert_lost_for(
            pair.server_connection(server),
            TransportErrorCode::PROTOCOL_VIOLATION,
        );
    }

    /// Verifies: REQ-QUIC-14. Technique: fault-injection. Oracle: specification.
    ///
    /// RFC 9001 section 6.3: a key phase changed by a packet whose number is
    /// not above every number the receiver has seen is a
    /// `KEY_UPDATE_ERROR`.
    #[test]
    fn a_key_update_with_a_packet_number_already_passed_is_a_key_update_error() {
        let mut pair = Pair::default();
        let (client, server) = pair.connect_with(client_config_with_deterministic_packet_numbers());
        pair.drive();
        let seen = pair.server_connection(server).spaces[SpaceId::Data].rx_packet;
        let now = pair.time;
        let connection = pair.client_connection(client);
        connection.force_key_update();
        // A peer that numbers its packet under the new keys as one seen.
        connection.spaces[SpaceId::Data].next_packet_number = seen;
        let ping = frame(FrameType::PING, &[]);
        let datagram = packet(connection, now, SpaceId::Data, &ping);
        deliver(&mut pair.server, now, &datagram);
        pair.drive();
        assert_lost_for(
            pair.server_connection(server),
            TransportErrorCode::KEY_UPDATE_ERROR,
        );
    }

    /// Verifies: REQ-QUIC-8. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9001 section 6.6: a packet that does not open is dropped and
    /// counted, and one past the keys' integrity limit ends the connection
    /// with `AEAD_LIMIT_REACHED`, sending nothing more.
    #[test]
    fn packets_that_do_not_open_are_dropped_until_the_integrity_limit_ends_the_connection() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let mut forged = vec![0x40];
        forged.extend_from_slice(&pair.client_connection(client).rem_cids.active());
        forged.extend_from_slice(&[0x5a; 40]);
        deliver(&mut pair.server, now, &forged);
        take_in(&mut pair.server, now, pair.client.address);
        let connection = pair.server_connection(server);
        assert_eq!(connection.authentication_failures, 1);
        assert!(!connection.is_closed());

        let limit = connection.spaces[SpaceId::Data]
            .crypto
            .as_ref()
            .expect("the 1-RTT keys")
            .packet
            .local
            .integrity_limit();
        // As many failed before, as no test could send.
        connection.authentication_failures = limit;
        deliver(&mut pair.server, now, &forged);
        take_in(&mut pair.server, now, pair.client.address);
        let connection = pair.server_connection(server);
        assert!(connection.is_drained());
        assert_lost_for(connection, TransportErrorCode::AEAD_LIMIT_REACHED);
    }

    /// Verifies: REQ-QUIC-10. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 10.3: a stateless reset too short for its header's
    /// protection to come off is still a reset where it ends with the
    /// peer's token, compared in constant time; with another token it is
    /// dropped.
    #[test]
    fn a_stateless_reset_too_short_to_open_is_taken_by_its_token_alone() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        // To the ID the server sends to now, so that the client takes it.
        let destination = pair.server_connection(server).rem_cids.active();
        let connection = pair.client_connection(client);
        let datagrams = connection.stats().udp_rx.datagrams;
        let token = connection
            .peer_params
            .stateless_reset_token
            .expect("the server's reset token");
        let mut reset = vec![0x40];
        reset.extend_from_slice(&destination);
        reset.extend_from_slice(&[0xee; 3]);
        let mut other = reset.clone();
        other.extend_from_slice(&[0; 16]);
        reset.extend_from_slice(&token);
        // Too short by one for the header protection's sample.
        assert_eq!(reset.len(), 36);

        deliver(&mut pair.client, now, &other);
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert_eq!(connection.stats().udp_rx.datagrams, datagrams + 1);
        assert!(!connection.is_closed());
        deliver(&mut pair.client, now, &reset);
        take_in(&mut pair.client, now, pair.server.address);
        assert_eq!(lost(pair.client_connection(client)), Some(Lost::Reset));
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// No end has 0-RTT keys: a 0-RTT packet is dropped before its header's
    /// protection is taken off.
    #[test]
    fn a_zero_rtt_packet_is_dropped_unread() {
        let (mut pair, _, server) = connected();
        let connection = pair.server_connection(server);
        let mut zero_rtt = vec![0xd0];
        zero_rtt.extend_from_slice(&version().to_be_bytes());
        zero_rtt.push(16);
        zero_rtt.extend_from_slice(&connection.handshake_cid);
        zero_rtt.push(16);
        zero_rtt.extend_from_slice(&[1; 16]);
        zero_rtt.extend_from_slice(&[0x40, 30]);
        zero_rtt.extend_from_slice(&[2; 30]);
        let parser = FixedLengthConnectionIdParser::new(cid_generator::LENGTH);
        let (decode, rest) =
            PartialDecode::new(BytesMut::from(&zero_rtt[..]), &parser, &[version()], true)
                .expect("a 0-RTT packet is read");
        assert!(rest.is_none());
        assert!(decode.is_0rtt());
        let token = ResetToken::from([2; 16]);
        assert!(packet_crypto::unprotect_header(decode, &connection.spaces, Some(token)).is_none());
    }

    /// Verifies: REQ-QUIC-8. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9001 section 6.6: an Initial or Handshake key at its
    /// confidentiality limit's last packet closes the connection with
    /// `AEAD_LIMIT_REACHED`; past it, the connection ends at once and sends
    /// nothing.
    #[test]
    fn a_handshake_key_at_its_confidentiality_limit_closes_and_past_it_ends_the_connection() {
        for past in [false, true] {
            let mut pair = Pair::default();
            let client = pair.begin_connect(client_config());
            if !past {
                // The hello goes whole first; a PING is then the limit's
                // last packet, and the close follows it.
                pair.drive_client();
                pair.client_connection(client).ping();
            }
            let connection = pair.client_connection(client);
            let space = &mut connection.spaces[SpaceId::Initial];
            let limit = space
                .crypto
                .as_ref()
                .expect("the Initial keys")
                .packet
                .local
                .confidentiality_limit();
            // As many sent before, as no test could send.
            space.sent_with_keys = if past { limit + 1 } else { limit - 1 };
            pair.drive();
            if past {
                assert_lost_for(
                    pair.client_connection(client),
                    TransportErrorCode::AEAD_LIMIT_REACHED,
                );
                pair.server.assert_no_accept();
            } else {
                assert!(pair.client_connection(client).is_closed());
                let server = pair.server.assert_accept();
                super::support::assert_closed_by_peer_with(
                    pair.server_connection(server),
                    TransportErrorCode::AEAD_LIMIT_REACHED,
                );
            }
        }
    }

    /// Verifies: REQ-QUIC-14. Technique: state-transition. Oracle: specification.
    ///
    /// RFC 9001 section 6: keys are updated only once the handshake is
    /// complete, and not again before the last update is done with.
    #[test]
    fn a_key_update_waits_for_the_handshake_and_for_the_last_update() {
        let mut pair = Pair::default();
        let client = pair.begin_connect(client_config());
        let connection = pair.client_connection(client);
        connection.force_key_update();
        assert!(!connection.key_phase);
        assert!(connection.prev_crypto.is_none());

        let (mut pair, client, _) = connected_between_key_updates();
        let connection = pair.client_connection(client);
        let phase = connection.key_phase;
        connection.force_key_update();
        connection.force_key_update();
        assert_eq!(connection.key_phase, !phase, "one update, not two");
        assert!(connection.prev_crypto.is_some());
    }

    /// Verifies: REQ-QUIC-8. Technique: fault-injection. Oracle: specification.
    ///
    /// Where the keys of the next key phase cannot be made, a key update
    /// ends the connection with `INTERNAL_ERROR` rather than send on under
    /// the old ones.
    #[test]
    fn a_key_update_without_the_next_keys_ends_the_connection_with_internal_error() {
        let (mut pair, client, _) = connected_between_key_updates();
        let connection = pair.client_connection(client);
        // The keys the provider would not make.
        connection.next_crypto = None;
        connection.force_key_update();
        assert!(connection.is_drained());
        assert_lost_for(connection, TransportErrorCode::INTERNAL_ERROR);
    }

    /// Verifies: REQ-QUIC-8, REQ-QUIC-15. Technique: fault-injection. Oracle: specification.
    ///
    /// A path MTU probe due when the key phase is used up and its next keys
    /// cannot be made is not sent: the connection ends with
    /// `INTERNAL_ERROR` and nothing goes under the worn keys.
    #[test]
    fn a_probe_due_when_the_next_keys_cannot_be_made_is_not_sent() {
        let (mut pair, client, _) = connected_between_key_updates();
        let now = pair.time;
        let connection = pair.client_connection(client);
        connection.path.reset(now, &connection.config);
        connection.next_crypto = None;
        connection.key_phase_size = 0;
        let mut buffer = Vec::new();
        assert!(connection.poll_transmit(now, 1, &mut buffer).is_none());
        assert_eq!(buffer, Vec::<u8>::new());
        assert_lost_for(connection, TransportErrorCode::INTERNAL_ERROR);
    }

    /// Verifies: REQ-QUIC-8, REQ-QUIC-14. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9001 sections 6.5 and 6.6: 1-RTT keys whose update is held back
    /// -- the last update not done with, as the peer stays on the old keys
    /// -- close the connection with `AEAD_LIMIT_REACHED` at their
    /// confidentiality limit's last packet, and past it end it at once,
    /// sending nothing more under them.
    #[test]
    fn one_rtt_keys_whose_update_is_held_back_close_at_their_limit_and_end_past_it() {
        for past in [false, true] {
            let (mut pair, client, server) = connected_between_key_updates();
            let now = pair.time;
            let connection = pair.client_connection(client);
            // An update the peer, staying on the old keys, has not yet
            // confirmed: the next is held back.
            connection.force_key_update();
            assert!(connection.prev_crypto.is_some());
            let phase = connection.key_phase;
            let limit = connection.spaces[SpaceId::Data]
                .crypto
                .as_ref()
                .expect("the 1-RTT keys")
                .packet
                .local
                .confidentiality_limit();
            // The phase used up, and as many sent before as no test could
            // send.
            connection.key_phase_size = 0;
            connection.spaces[SpaceId::Data].sent_with_keys =
                if past { limit + 1 } else { limit - 1 };
            connection.ping();
            if past {
                let mut buffer = Vec::new();
                assert!(connection.poll_transmit(now, 1, &mut buffer).is_none());
                assert_eq!(buffer, Vec::<u8>::new());
                assert_eq!(connection.key_phase, phase, "no second update");
                assert_lost_for(connection, TransportErrorCode::AEAD_LIMIT_REACHED);
            } else {
                pair.drive();
                let connection = pair.client_connection(client);
                assert_eq!(connection.key_phase, phase, "no second update");
                assert!(connection.is_closed());
                super::support::assert_closed_by_peer_with(
                    pair.server_connection(server),
                    TransportErrorCode::AEAD_LIMIT_REACHED,
                );
            }
        }
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    ///
    /// A path MTU probe is a `PING` padded to the size probed (RFC 9000
    /// section 14.4).
    #[test]
    fn a_path_mtu_probe_is_a_padded_ping() {
        let (mut pair, client, _) = connected();
        let now = pair.time;
        let connection = pair.client_connection(client);
        connection.path.reset(now, &connection.config);
        let before = connection.stats();
        let mut buffer = Vec::new();
        let transmit = connection
            .poll_transmit(now, 1, &mut buffer)
            .expect("a probe is sent");
        let after = connection.stats();
        assert_eq!(
            after.path.sent_plpmtud_probes - before.path.sent_plpmtud_probes,
            1
        );
        assert_eq!(after.frame_tx.ping - before.frame_tx.ping, 1);
        assert!(transmit.size > usize::from(crate::MIN_INITIAL_SIZE));
        assert!(connection.timers.get(Timer::LossDetection).is_some());
    }

    /// Verifies: REQ-QUIC-8. Technique: fault-injection. Oracle: specification.
    ///
    /// A failure of this machine's own -- as a random source that gives
    /// nothing for a skipped packet number -- ends the connection at once
    /// with `INTERNAL_ERROR`; a success passes its value on.
    #[test]
    fn a_failure_of_the_machine_ends_the_connection_with_internal_error() {
        let (mut pair, client, _) = connected();
        let connection = pair.client_connection(client);
        assert_eq!(connection.or_killed(randomness(Ok::<u64, ()>(7))), Some(7));
        assert!(!connection.is_closed());
        assert_eq!(connection.or_killed(randomness(Err::<u64, ()>(()))), None);
        assert!(connection.is_drained());
        assert_lost_for(connection, TransportErrorCode::INTERNAL_ERROR);
    }

    /// Verifies: REQ-QUIC-8. Technique: fault-injection. Oracle: specification.
    ///
    /// A packet whose protection cannot be laid -- here its keys gone
    /// between its start and its end -- leaves nothing of itself after the
    /// datagram before it, is not counted as sent, and ends the connection
    /// with `INTERNAL_ERROR`.
    #[test]
    fn a_packet_whose_protection_cannot_be_laid_is_taken_out_and_ends_the_connection() {
        let (mut pair, client, _) = connected();
        let now = pair.time;
        let connection = pair.client_connection(client);
        let before = vec![0x55; 7];
        let mut buffer = before.clone();
        let destination = connection.rem_cids.active();
        let capacity = buffer.len() + usize::from(connection.path.current_mtu());
        let builder = PacketBuilder::new(
            now,
            SpaceId::Data,
            destination,
            &mut buffer,
            capacity,
            before.len(),
            true,
            connection,
        )
        .expect("the packet is begun");
        buffer.extend_from_slice(&frame(FrameType::PING, &[]));
        let sent = connection.stats().path.sent_packets;
        connection.spaces[SpaceId::Data].crypto = None;
        builder.finish_and_track(now, connection, Some(SentFrames::default()), &mut buffer);
        assert_eq!(buffer, before);
        assert_eq!(connection.stats().path.sent_packets, sent);
        assert_lost_for(connection, TransportErrorCode::INTERNAL_ERROR);
    }
}

/// Migration (RFC 9000 section 9): a path validation that times out, a
/// client that moves again before it held, a NAT rebinding that keeps the
/// path's estimates, a server with no spare ID of its client, and a
/// challenge from another address answered there.
mod migration {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::support::{connected, deliver, followed, frame, packet, take_in};
    use crate::{
        ConnectionHandle, Duration, MIN_INITIAL_SIZE,
        cid_queue::CidQueue,
        connection::timer::Timer,
        frame::FrameType,
        packet::SpaceId,
        tests::pair::{Pair, next_client_port},
    };

    /// Moves the client to `address` and has its next packet, a ping, taken
    /// in by the server there; the server's answers are held back.
    fn move_client(pair: &mut Pair, client: ConnectionHandle, address: SocketAddr) {
        pair.client.address = address;
        pair.client_connection(client).ping();
        pair.drive_client();
        pair.time += pair.latency;
        let now = pair.time;
        take_in(&mut pair.server, now, address);
    }

    /// A port of its own on the IPv6 loopback address.
    fn new_address() -> SocketAddr {
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), next_client_port())
    }

    /// Verifies: REQ-QUIC-14. Technique: state-transition. Oracle: specification.
    ///
    /// RFC 9000 section 9.3.2: a new path that is not validated within three
    /// probe timeouts is abandoned for the path before it.
    #[test]
    fn a_server_returns_to_the_old_path_when_the_new_one_is_never_validated() {
        let (mut pair, client, server) = connected();
        let old = pair.client.address;
        let new = new_address();
        move_client(&mut pair, client, new);
        let connection = pair.server_connection(server);
        assert_eq!(connection.remote_address(), new);
        let due = connection
            .timers
            .get(Timer::PathValidation)
            .expect("the new path's validation is timed");
        connection.handle_timeout(due);
        assert_eq!(connection.remote_address(), old);
        assert!(connection.path.challenge.is_none());
        assert!(connection.prev_path.is_none());
    }

    /// Verifies: REQ-QUIC-14. Technique: state-transition. Oracle: specification.
    ///
    /// A client that moves again before its new path is validated leaves
    /// the server keeping the last validated path to fall back on, and the
    /// newest path is then validated.
    #[test]
    fn a_server_keeps_the_validated_path_while_its_client_moves_again_before_validation() {
        let (mut pair, client, server) = connected();
        let validated = pair.client.address;
        move_client(&mut pair, client, new_address());
        let newest = new_address();
        move_client(&mut pair, client, newest);
        let connection = pair.server_connection(server);
        assert_eq!(connection.remote_address(), newest);
        let kept = connection.prev_path.as_ref().map(|(_, path)| path.remote);
        assert_eq!(kept, Some(validated));

        pair.drive();
        let connection = pair.server_connection(server);
        assert_eq!(connection.remote_address(), newest);
        assert!(connection.path.validated);
        assert!(!connection.is_closed());
    }

    /// Verifies: REQ-QUIC-6, REQ-QUIC-14. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 9.4: a client that moves to another port of its
    /// IPv4 address -- a NAT rebinding -- keeps its path's round-trip
    /// estimate; one that moves to another address starts anew.
    #[test]
    fn a_port_change_within_an_ipv4_address_keeps_the_round_trip_estimate() {
        let mut pair = Pair::default();
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        pair.server.address = SocketAddr::new(loopback, pair.server.address.port());
        pair.client.address = SocketAddr::new(loopback, pair.client.address.port());
        pair.latency = Duration::from_millis(10);
        let (client, server) = pair.connect();
        pair.drive();
        let measured = pair.server_connection(server).path.rtt.get();
        let initial = pair.server_connection(server).config.initial_rtt;
        assert_ne!(measured, initial);

        move_client(
            &mut pair,
            client,
            SocketAddr::new(loopback, next_client_port()),
        );
        assert_eq!(pair.server_connection(server).path.rtt.get(), measured);

        let other = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), next_client_port());
        move_client(&mut pair, client, other);
        assert_eq!(pair.server_connection(server).path.rtt.get(), initial);
    }

    /// Verifies: REQ-QUIC-7, REQ-QUIC-14. Technique: boundary. Oracle: specification.
    ///
    /// A server whose client gave it no spare connection ID follows the
    /// client to its new address on the ID it has (RFC 9000 section 9.5
    /// lets it), and the connection goes on.
    #[test]
    fn a_server_without_a_spare_id_of_its_client_follows_it_on_the_id_it_has() {
        let (mut pair, client, server) = connected();
        let connection = pair.server_connection(server);
        let id = connection.rem_cids.active();
        connection.rem_cids = CidQueue::new(id);
        let new = new_address();
        move_client(&mut pair, client, new);
        pair.drive();
        let connection = pair.server_connection(server);
        assert_eq!(connection.remote_address(), new);
        assert_eq!(connection.rem_cids.active(), id);
        assert!(!connection.is_closed());
    }

    /// Verifies: REQ-QUIC-13, REQ-QUIC-14. Technique: scenario. Oracle: specification.
    ///
    /// RFC 9000 section 8.2.2: a `PATH_CHALLENGE` from another address, in a
    /// probing packet, is answered there with a `PATH_RESPONSE` alone,
    /// padded to 1,200 bytes; the server stays on its path.
    #[test]
    fn a_challenge_from_another_address_is_answered_there_padded() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let elsewhere = new_address();
        let challenge = followed(frame(FrameType::PATH_CHALLENGE, &[]), &[7; 8]);
        let datagram = packet(
            pair.client_connection(client),
            now,
            SpaceId::Data,
            &challenge,
        );
        deliver(&mut pair.server, now, &datagram);
        take_in(&mut pair.server, now, elsewhere);
        let answers: Vec<_> = pair
            .server
            .outbound
            .iter()
            .filter(|(transmit, _)| transmit.destination == elsewhere)
            .collect();
        assert_eq!(answers.len(), 1);
        assert!(answers[0].1.len() >= usize::from(MIN_INITIAL_SIZE));
        let on_path = pair.client.address;
        let connection = pair.server_connection(server);
        assert_eq!(connection.remote_address(), on_path);
        assert_eq!(connection.stats().frame_tx.path_response, 1);
    }
}

/// Loss recovery and transmission (RFC 9002, RFC 9000 sections 8 and 13):
/// acknowledgements a peer may send out of order or with wrong ECN counts,
/// persistent congestion, the probe that breaks an amplification deadlock,
/// the amplification limit, and pacing.
mod recovery {
    use std::{mem, sync::Arc};

    use super::support::{coalesced, connected, deliver, frame, packet, server_answered, take_in};
    use crate::{
        ConnectionHandle, Dir, Duration, TransportConfig,
        connection::timer::Timer,
        frame::{self, EcnCounts, FrameType},
        packet::SpaceId,
        range_set::ArrayRangeSet,
        tests::pair::{Pair, client_config, stream_chunks},
    };

    /// An acknowledgement of `numbers`, with `ecn`'s counts where given.
    fn ack(numbers: &[u64], ecn: Option<&EcnCounts>) -> Vec<u8> {
        let mut ranges = ArrayRangeSet::new();
        for number in numbers {
            ranges.insert_one(*number);
        }
        let mut bytes = Vec::new();
        frame::Ack::encode(0, &ranges, ecn, &mut bytes);
        bytes
    }

    /// The client of a connected pair has sent two pings the network lost:
    /// answers the pair, the client's handle, the server's and the two
    /// packets' numbers.
    fn two_pings_lost() -> (Pair, ConnectionHandle, ConnectionHandle, [u64; 2]) {
        let (mut pair, client, server) = connected();
        for _ in 0..2 {
            pair.client_connection(client).ping();
            pair.drive_client();
        }
        pair.server.inbound.clear();
        let sent = &pair.client_connection(client).spaces[SpaceId::Data].sent_packets;
        let mut numbers = sent.keys().rev().take(2).copied();
        let last = numbers.next().expect("two pings");
        let first = numbers.next().expect("two pings");
        (pair, client, server, [first, last])
    }

    /// `frames` from the server, taken in by the client alone.
    fn to_client(pair: &mut Pair, server: ConnectionHandle, frames: &[u8]) {
        let now = pair.time;
        let datagram = packet(pair.server_connection(server), now, SpaceId::Data, frames);
        deliver(&mut pair.client, now, &datagram);
        take_in(&mut pair.client, now, pair.server.address);
    }

    /// Verifies: REQ-QUIC-6. Technique: fault-injection. Oracle: specification.
    ///
    /// RFC 9000 section 13.4.2.1: ECN counts that contradict what was sent
    /// -- ECT(1) where only ECT(0) went -- end the use of ECN on the path.
    #[test]
    fn ecn_counts_that_contradict_what_was_sent_end_the_use_of_ecn() {
        let (mut pair, client, server, [_, last]) = two_pings_lost();
        let fed = pair.client_connection(client).spaces[SpaceId::Data].ecn_feedback;
        assert!(pair.client_connection(client).using_ecn());
        let counts = EcnCounts {
            ect0: fed.ect0 + 1,
            ect1: fed.ect1 + 1,
            ce: fed.ce,
        };
        to_client(&mut pair, server, &ack(&[last], Some(&counts)));
        let connection = pair.client_connection(client);
        assert!(!connection.using_ecn());
        assert!(!connection.is_closed());
    }

    /// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
    ///
    /// ECN counts are checked only in an acknowledgement that raises the
    /// largest acknowledged (RFC 9000 section 13.4.2.1): a later one of an
    /// older packet settles it and leaves ECN in use, whatever it counts.
    #[test]
    fn an_older_acknowledgement_settles_its_packet_and_leaves_ecn_in_use() {
        let (mut pair, client, server, [first, last]) = two_pings_lost();
        let fed = pair.client_connection(client).spaces[SpaceId::Data].ecn_feedback;
        let counts = EcnCounts {
            ect0: fed.ect0 + 1,
            ..fed
        };
        to_client(&mut pair, server, &ack(&[last], Some(&counts)));
        to_client(&mut pair, server, &ack(&[first], Some(&EcnCounts::ZERO)));
        let connection = pair.client_connection(client);
        assert!(connection.using_ecn());
        let sent = &connection.spaces[SpaceId::Data].sent_packets;
        assert!(!sent.contains_key(&first) && !sent.contains_key(&last));
    }

    /// Verifies: REQ-QUIC-6. Technique: example. Oracle: specification.
    ///
    /// An acknowledgement whose largest packet is one the sender did not
    /// track -- a packet sent outside its record, as a peer's view of it is
    /// only the number -- still raises the largest acknowledged.
    #[test]
    fn an_acknowledgement_of_an_untracked_packet_raises_the_largest_acknowledged() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let connection = pair.client_connection(client);
        let number = connection
            .packet_number_filter
            .peek(&connection.spaces[SpaceId::Data]);
        // The server acknowledges the PING within its maximum delay (RFC
        // 9000 section 13.2.1).
        let ping = frame(FrameType::PING, &[]);
        let datagram = packet(connection, now, SpaceId::Data, &ping);
        deliver(&mut pair.server, now, &datagram);
        pair.drive();
        // The server's acknowledgement came last, once both ends were idle.
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        let largest = connection.spaces[SpaceId::Data].largest_acked_packet;
        assert!(largest >= Some(number), "{largest:?} < {number}");
        assert!(!pair.server_connection(server).is_closed());
    }

    /// Verifies: REQ-QUIC-6. Technique: fault-injection. Oracle: specification.
    ///
    /// RFC 9002 section 7.6: ack-eliciting packets lost over longer than the
    /// persistent congestion period, with none acknowledged between, cut
    /// the congestion window to its minimum.
    #[test]
    fn losses_over_the_persistent_congestion_period_cut_the_window_to_its_minimum() {
        let (mut pair, client, _) = connected();
        pair.client_connection(client).ping();
        for _ in 0..6 {
            pair.drive_client();
            pair.server.inbound.clear();
            let probe = pair
                .client_connection(client)
                .timers
                .get(Timer::LossDetection)
                .expect("a probe is timed");
            pair.time = probe;
        }
        pair.drive_client();
        pair.drive_server();
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        let minimum = 2 * u64::from(connection.path.current_mtu());
        assert_eq!(connection.path.congestion.window(), minimum);
        assert!(connection.stats().path.congestion_events >= 1);
    }

    /// Verifies: REQ-QUIC-6, REQ-QUIC-13. Technique: fault-injection. Oracle: specification.
    ///
    /// RFC 9002 section 6.2.2.1: a client with nothing in flight whose
    /// address the server may not have validated -- its Initial
    /// acknowledged, the server's Handshake packets lost -- still sends one
    /// probe when the probe timeout runs out, so that the server is not
    /// left blocked by its amplification limit.
    #[test]
    fn a_client_with_nothing_in_flight_probes_until_its_address_is_validated() {
        let (mut pair, client, server) = server_answered();
        let packets: Vec<Vec<u8>> = mem::take(&mut pair.client.inbound)
            .into_iter()
            .flat_map(|(_, _, datagram)| coalesced(&datagram))
            .collect();
        let now = pair.time;
        deliver(&mut pair.client, now, &packets[0]);
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        assert_eq!(connection.path.in_flight.ack_eliciting, 0);
        let pings = connection.stats().frame_tx.ping;
        let due = connection
            .timers
            .get(Timer::LossDetection)
            .expect("a probe is timed");
        pair.time = due;
        take_in(&mut pair.client, due, pair.server.address);
        let connection = pair.client_connection(client);
        assert_eq!(connection.pto_count, 1);
        assert_eq!(connection.stats().frame_tx.ping, pings + 1);

        for packet in &packets[1..] {
            deliver(&mut pair.client, due, packet);
        }
        pair.drive();
        pair.finish_connect(client, server);
    }

    /// Verifies: REQ-QUIC-13. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 8.1: a server whose answers to an unvalidated
    /// address are all lost probes until it sent three times what it
    /// received, then neither sends nor sets a probe timeout; the client's
    /// own probe lifts the limit and the handshake completes.
    #[test]
    fn a_server_whose_answers_are_lost_stops_probing_at_its_amplification_limit() {
        let (mut pair, client, server) = server_answered();
        for round in 0.. {
            assert!(round < 10, "the server probes without end");
            // The server's flight and probes are lost on the way.
            pair.client.inbound.clear();
            let Some(due) = pair
                .server_connection(server)
                .timers
                .get(Timer::LossDetection)
            else {
                break;
            };
            pair.time = due;
            pair.server.drive_outgoing(due);
            pair.server.outbound.clear();
        }
        let connection = pair.server_connection(server);
        assert!(connection.path.anti_amplification_blocked(1));
        assert!(connection.path.total_sent > 2 * connection.total_recvd());
        assert!(!connection.is_closed());
        let sent = connection.path.total_sent;
        let now = pair.time;
        pair.server.drive_outgoing(now);
        assert!(
            pair.server.outbound.is_empty(),
            "a blocked server sends nothing"
        );
        assert_eq!(pair.server_connection(server).path.total_sent, sent);

        pair.drive();
        pair.finish_connect(client, server);
    }

    /// Verifies: REQ-QUIC-6. Technique: example. Oracle: specification.
    ///
    /// A client that pads its datagrams to the MTU counts a padded
    /// acknowledgement in flight, but times its probe from its last
    /// ack-eliciting packet alone (RFC 9002 section 6.2.1): here its
    /// Handshake Finished.
    #[test]
    fn a_padded_acknowledgement_is_in_flight_but_times_no_probe() {
        let mut transport = TransportConfig::default();
        transport.pad_to_mtu(true);
        let mut config = client_config();
        config.transport_config(Arc::new(transport));
        let mut pair = Pair::default();
        let client = pair.begin_connect(config);
        pair.drive_client();
        pair.drive_server();
        let server = pair.server.assert_accept();
        let now = pair.time;
        take_in(&mut pair.client, now, pair.server.address);
        let connection = pair.client_connection(client);
        let finished = connection.spaces[SpaceId::Handshake]
            .time_of_last_ack_eliciting_packet
            .expect("the Finished is in flight");
        assert_eq!(
            connection.timers.get(Timer::LossDetection),
            Some(finished + connection.path.rtt.pto_base())
        );
        assert!(connection.spaces[SpaceId::Data].has_in_flight());
        pair.drive();
        pair.finish_connect(client, server);
    }

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// RFC 9002 section 7.7: a sender whose congestion window outgrew a
    /// burst paces its packets over the round trip, and every byte arrives.
    #[test]
    fn a_large_transfer_over_a_long_path_is_paced_and_arrives_whole() {
        let mut pair = Pair {
            latency: Duration::from_millis(50),
            ..Pair::default()
        };
        let (client, server) = pair.connect();
        pair.drive();
        let stream = pair
            .client_streams(client)
            .open(Dir::Uni)
            .expect("a stream opens");
        let data = vec![0x44; 400_000];
        assert_eq!(
            pair.client_send(client, stream).write(&data),
            Ok(data.len())
        );
        let mut paced = false;
        while pair.step() {
            paced |= pair
                .client_connection(client)
                .timers
                .get(Timer::Pacing)
                .is_some();
        }
        assert!(paced);
        assert_eq!(pair.server_streams(server).accept(Dir::Uni), Some(stream));
        let read = stream_chunks(&mut pair.server_receive(server, stream));
        assert_eq!(read.len(), data.len());
    }
}

/// A connection's own state and what the application asks of it: a second
/// close, the limits it changes, its description, the credit a stopped
/// stream gives back, and a closed connection asking for no more IDs.
mod state {
    use std::{iter, sync::Arc};

    use bytes::Bytes;

    use super::support::{connected, lost, var};
    use crate::{
        ConnectionEvent, ConnectionId, Dir, Duration, Endpoint, Lost, TransportConfig, VarInt,
        connection::timer::Timer,
        packet::SpaceId,
        shared::{ConnectionEventInner, EndpointEventInner, IssuedCid},
        tests::pair::{Pair, endpoint_config, server_config, stream_chunks},
        token::ResetToken,
    };

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A connection closes once: a second close changes nothing, and the
    /// peer hears the first's code and reason.
    #[test]
    fn a_second_close_changes_nothing() {
        let (mut pair, client, server) = connected();
        let now = pair.time;
        let connection = pair.client_connection(client);
        connection.close(now, VarInt(1), Bytes::from_static(b"first"));
        connection.close(now, VarInt(2), Bytes::from_static(b"second"));
        pair.drive();
        match lost(pair.server_connection(server)) {
            Some(Lost::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, VarInt(1));
                assert_eq!(&close.reason[..], b"first");
            }
            other => panic!("lost for {other:?}"),
        }
    }

    /// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 4.6: as the peer's streams end and are read whole,
    /// the limit of its streams rises and is told to it by `MAX_STREAMS`,
    /// after which it opens as many more as ended.
    #[test]
    fn a_stream_limit_raised_as_streams_end_is_told_to_the_peer_who_opens_that_many() {
        let (mut pair, client, server) = connected();
        let opened: Vec<_> = iter::from_fn(|| pair.client_streams(client).open(Dir::Uni)).collect();
        assert_ne!(opened.len(), 0, "the peer opens streams up to its limit");
        for &stream in &opened {
            pair.client_send(client, stream)
                .finish()
                .expect("the stream finishes");
        }
        pair.drive();
        for &stream in &opened {
            assert_eq!(pair.server_streams(server).accept(Dir::Uni), Some(stream));
            assert_eq!(
                stream_chunks(&mut pair.server_receive(server, stream)),
                Vec::<u8>::new()
            );
        }
        pair.drive();
        assert!(
            pair.client_connection(client)
                .stats()
                .frame_rx
                .max_streams_uni
                >= 1
        );
        let more = iter::from_fn(|| pair.client_streams(client).open(Dir::Uni)).count();
        assert_eq!(more, opened.len());
    }

    /// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// A connection's receive window lowered gives the peer no new credit:
    /// no `MAX_DATA` goes (RFC 9000 section 4.1 lets a window only grow).
    #[test]
    fn a_lowered_receive_window_sends_no_max_data() {
        let (mut pair, _, server) = connected();
        let sent = pair.server_connection(server).stats().frame_tx.max_data;
        pair.server_connection(server)
            .set_receive_window(var(1_000));
        assert!(
            !pair.server_connection(server).spaces[SpaceId::Data]
                .pending
                .max_data
        );
        pair.drive();
        assert_eq!(
            pair.server_connection(server).stats().frame_tx.max_data,
            sent
        );
    }

    /// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
    ///
    /// RFC 9000 section 3.5: data that comes on a stream the receiver
    /// stopped is discarded, and its credit is given back to the connection,
    /// so that the peer's other streams go on within the window.
    #[test]
    fn data_on_a_stopped_stream_is_credited_back_to_the_connection() {
        let mut config = server_config();
        let mut transport = TransportConfig::default();
        transport.receive_window(var(2_000));
        transport.stream_receive_window(var(2_000));
        config.transport = Arc::new(transport);
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        let (client, server) = pair.connect();
        pair.drive();

        let stopped = pair
            .client_streams(client)
            .open(Dir::Uni)
            .expect("a stream opens");
        assert_eq!(
            pair.client_send(client, stopped).write(&[1; 1_500]),
            Ok(1_500)
        );
        pair.drive();
        assert_eq!(pair.server_streams(server).accept(Dir::Uni), Some(stopped));
        pair.server_receive(server, stopped)
            .stop(var(0))
            .expect("the stream is stopped");
        // More comes before the client hears of the stop.
        assert_eq!(pair.client_send(client, stopped).write(&[2; 400]), Ok(400));
        pair.drive_client();
        pair.drive();

        let other = pair
            .client_streams(client)
            .open(Dir::Uni)
            .expect("a stream opens");
        let mut written = 0;
        for _ in 0..20 {
            if let Ok(count) = pair
                .client_send(client, other)
                .write(&[3; 1_500][written..])
            {
                written += count;
            }
            pair.drive();
            if written == 1_500 {
                break;
            }
        }
        assert_eq!(written, 1_500);
        assert_eq!(pair.server_streams(server).accept(Dir::Uni), Some(other));
        assert_eq!(
            stream_chunks(&mut pair.server_receive(server, other)).len(),
            1_500
        );
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-7. Technique: state-transition. Oracle: specification.
    ///
    /// A closed connection whose issued ID runs out of its lifetime asks
    /// its endpoint for no new IDs: it issues none any more.
    #[test]
    fn a_closed_connection_asks_for_no_new_ids_when_one_runs_out() {
        let mut server_endpoint = endpoint_config();
        server_endpoint.cid_lifetime(Some(Duration::from_secs(1)));
        let server = Endpoint::new(
            Arc::new(server_endpoint),
            Some(Arc::new(server_config())),
            true,
        )
        .expect("the server endpoint is made");
        let client = Endpoint::new(Arc::new(endpoint_config()), None, true)
            .expect("the client endpoint is made");
        let mut pair = Pair::new_from_endpoint(client, server);
        let (_, server) = pair.connect();
        let now = pair.time;
        let connection = pair.server_connection(server);
        connection.close(now, VarInt(0), Bytes::new());
        while connection.poll_endpoint_events().is_some() {}

        // IDs the endpoint issued as the connection closed.
        let issued = IssuedCid {
            sequence: 9,
            id: ConnectionId::new(&[9; 16]),
            reset_token: ResetToken::from([9; 16]),
        };
        connection.handle_event(ConnectionEvent(ConnectionEventInner::NewIdentifiers(
            vec![issued],
            now,
        )));
        let due = connection
            .timers
            .get(Timer::PushNewCid)
            .expect("the IDs' lifetime is timed");
        connection.handle_timeout(due);
        let asked = iter::from_fn(|| connection.poll_endpoint_events())
            .any(|event| matches!(event.0, EndpointEventInner::NeedIdentifiers(..)));
        assert!(!asked);
    }

    /// Verifies: REQ-QUIC-8. Technique: example. Oracle: specification.
    ///
    /// A connection describes itself by its handshake ID alone: none of its
    /// keys is shown.
    #[test]
    fn a_connection_describes_itself_by_its_handshake_id_alone() {
        let (mut pair, client, _) = connected();
        let connection = pair.client_connection(client);
        let id = format!("{:?}", connection.handshake_cid);
        assert_eq!(
            format!("{connection:?}"),
            format!("Connection {{ handshake_cid: {id}, .. }}")
        );
    }
}

/// The local connection IDs' state (RFC 9000 section 5.1): their
/// lifetimes, the retire-prior-to value that asks the peer to retire them,
/// and the peer's retirements.
mod cid_state {
    use crate::{
        ConnectionId, Duration, Instant, TransportErrorCode, connection::cid_state::CidState,
        shared::IssuedCid, token::ResetToken,
    };

    /// The ID of sequence number `sequence`.
    fn issued(sequence: u64) -> IssuedCid {
        IssuedCid {
            sequence,
            id: ConnectionId::new(&[1; 16]),
            reset_token: ResetToken::from([1; 16]),
        }
    }

    /// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
    ///
    /// An ID's lifetime past what the clock holds never runs out.
    #[test]
    fn a_lifetime_past_the_clocks_reach_never_runs_out() {
        let mut state = CidState::new(16, Some(Duration::MAX), Instant::now(), 2);
        assert_eq!(state.next_timeout(), None);
    }

    /// Verifies: REQ-QUIC-7. Technique: state-transition. Oracle: specification.
    ///
    /// IDs issued together run out together, later ones later; retire-prior-to
    /// moves past those that ran out only once the peer retired every one it
    /// was asked to before (RFC 9000 section 5.1.2), and an empty issue
    /// changes nothing.
    #[test]
    fn retire_prior_to_moves_on_only_once_the_peer_retired_what_it_was_asked_to() {
        let start = Instant::now();
        let lifetime = Duration::from_secs(10);
        let mut state = CidState::new(16, Some(lifetime), start, 2);
        state.new_cids(&[], start);
        assert_eq!(state.next_timeout(), Some(start + lifetime));
        let later = start + Duration::from_secs(1);
        state.new_cids(&[issued(2), issued(3)], later);
        assert_eq!(state.next_timeout(), Some(start + lifetime));

        // The handshake's IDs, 0 and 1, run out: the peer is asked to
        // retire them.
        assert!(state.on_cid_timeout());
        assert_eq!(state.retire_prior_to(), 2);
        assert_eq!(state.next_timeout(), Some(later + lifetime));
        // 2 and 3 run out before the peer retired 0 and 1: nothing moves.
        assert!(!state.on_cid_timeout());
        assert_eq!(state.retire_prior_to(), 2);

        assert_eq!(state.on_cid_retirement(0, 8), Ok(true));
        assert_eq!(state.on_cid_retirement(1, 8), Ok(true));
        // Nothing more runs out; the last asked for was retired.
        assert!(!state.on_cid_timeout());
        assert_eq!(state.retire_prior_to(), 2);
        assert_eq!(state.next_timeout(), None);
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-7. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 19.16: retiring the sequence number one past the
    /// last issued is a `PROTOCOL_VIOLATION`; the last issued is retired,
    /// and a new ID may be issued where fewer than the limit are active.
    #[test]
    fn retiring_one_past_the_last_issued_id_is_a_protocol_violation() {
        let mut state = CidState::new(16, None, Instant::now(), 3);
        assert_eq!(
            state.on_cid_retirement(3, 3).map_err(|error| error.code),
            Err(TransportErrorCode::PROTOCOL_VIOLATION)
        );
        assert_eq!(state.on_cid_retirement(2, 3), Ok(true));
        assert_eq!(state.on_cid_retirement(1, 1), Ok(false));
    }
}

/// What the crate's errors say: every variant of the errors of its
/// connection IDs, configuration, connections and streams, as a person
/// reads it (REQ-QUIC-16).
mod texts {
    use bytes::Bytes;

    use crate::{
        ApplicationClose, ClosedStream, ConnectionClose, FrameType, InvalidCid, Lost,
        Misconfigured, TransportError, TransportErrorCode, Unfinished, Unmade, Unread, Unreadable,
        Unwritten, VarInt, coding::UnexpectedEnd,
    };

    /// Verifies: REQ-QUIC-1, REQ-QUIC-5, REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// Every error of the crate's connection IDs, configuration,
    /// connections and streams reads in the project's own words, one
    /// variant each: what happened and, where something can be done, what;
    /// a peer's close by its code's name and meaning and the peer's reason
    /// quoted on one line.
    #[test]
    fn every_connection_error_of_the_crate_reads_as_its_own_text() {
        let close = ConnectionClose {
            error_code: TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
            frame_type: Some(FrameType::CRYPTO),
            reason: Bytes::from_static(b"over the limit\n"),
        };
        let application = ApplicationClose {
            error_code: VarInt(42),
            reason: Bytes::from_static(b"going away"),
        };
        let texts: Vec<(String, &str)> = vec![
            (
                InvalidCid.to_string(),
                "the connection ID was not issued by this endpoint",
            ),
            (
                Unmade::Taken.to_string(),
                "the connection ID drawn is one the endpoint routes already",
            ),
            (
                UnexpectedEnd.to_string(),
                "the bytes end before the value read from them does",
            ),
            (
                Misconfigured::OutOfBounds.to_string(),
                "the value lies outside the bounds RFC 9000 allows it: a UDP payload of 1,200 to 65,527 bytes",
            ),
            (
                Lost::VersionMismatch.to_string(),
                "the peer speaks none of the QUIC versions this end speaks",
            ),
            (
                Lost::TransportError(TransportError::PROTOCOL_VIOLATION("a frame of no packet"))
                    .to_string(),
                "PROTOCOL_VIOLATION (0x0a, the protocol was broken in a way no narrower code names): a frame of no packet",
            ),
            (
                Lost::ConnectionClosed(close).to_string(),
                r#"the peer's transport closed the connection with CRYPTO_BUFFER_EXCEEDED (0x0d, more data arrived in CRYPTO frames than the receiver holds) in a CRYPTO frame, saying "over the limit\n""#,
            ),
            (
                Lost::ApplicationClosed(application).to_string(),
                r#"the peer's application closed the connection with application error code 42, saying "going away""#,
            ),
            (
                Lost::Reset.to_string(),
                "the peer reset the connection, which it no longer knows -- likely after a restart",
            ),
            (
                Lost::TimedOut.to_string(),
                "the peer was silent for longer than the idle timeout",
            ),
            (
                Lost::LocallyClosed.to_string(),
                "this end closed the connection",
            ),
            (
                ClosedStream::default().to_string(),
                "the stream is not open: never opened, or finished or reset already",
            ),
            (
                Unread::Blocked.to_string(),
                "no data of the stream has arrived to read yet",
            ),
            (
                Unread::Reset(VarInt(7)).to_string(),
                "the peer reset the stream with application error code 7",
            ),
            (
                Unreadable::ClosedStream.to_string(),
                "the stream is not open for reading: never opened, or stopped, finished or reset already",
            ),
            (
                Unreadable::IllegalOrderedRead.to_string(),
                "an ordered read cannot follow an unordered one on the same stream",
            ),
            (
                Unwritten::Blocked.to_string(),
                "the stream takes no more data until the peer grants more credit",
            ),
            (
                Unwritten::Stopped(VarInt(7)).to_string(),
                "the peer stopped the stream with application error code 7",
            ),
            (
                Unwritten::ClosedStream.to_string(),
                "the stream is not open: never opened, or finished or reset already",
            ),
            (
                Unfinished::Stopped(VarInt(7)).to_string(),
                "the peer stopped the stream with application error code 7",
            ),
            (
                Unfinished::ClosedStream.to_string(),
                "the stream is not open: never opened, or finished or reset already",
            ),
        ];
        for (said, expected) in texts {
            assert_eq!(said, expected);
        }
    }
}

/// The link's transport profile (`link::profile`) held at its bounds by a
/// peer holding the link's keys: a stream past the count it grants, and
/// data past its window, each closed with the code RFC 9000 names.
mod link_profile {
    use crate::{
        Dir, Lost, Side, StreamId, TransportErrorCode,
        harness::{self, Linked, Role},
        link::WINDOW,
    };

    /// A STREAM frame of the stream `id` carrying `data` from `offset` on.
    fn stream_frame(id: StreamId, offset: u64, data: &[u8]) -> Vec<u8> {
        harness::stream_frame(id, offset, data, false)
    }

    /// Holds that the end of `role` closed its connection with `code`.
    fn assert_closed_with(linked: &Linked, role: Role, code: TransportErrorCode) {
        match linked.lost(role) {
            Some(Lost::TransportError(error)) => {
                assert_eq!(error.code, code, "{}", atomos_error::said(error));
            }
            other => panic!("{role:?} lost for {other:?}, not {code:?}"),
        }
    }

    /// Verifies: REQ-QUIC-19, REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// The answering end takes the one bidirectional stream the starting
    /// end opened, and closes with `STREAM_LIMIT_ERROR` at a second one or
    /// at any unidirectional stream (RFC 9000 section 4.6).
    #[test]
    fn the_answering_end_takes_one_bidirectional_stream_and_no_other() {
        let mut linked = Linked::connected(10).expect("the pair connects");
        linked.deliver(
            Role::Answering,
            &stream_frame(StreamId::new(Side::Client, Dir::Bi, 0), 0, b"evidence"),
        );
        assert!(linked.lost(Role::Answering).is_none());
        for beyond in [
            StreamId::new(Side::Client, Dir::Bi, 1),
            StreamId::new(Side::Client, Dir::Uni, 0),
        ] {
            let mut linked = Linked::connected(11).expect("the pair connects");
            linked.deliver(Role::Answering, &stream_frame(beyond, 0, b"more"));
            assert_closed_with(
                &linked,
                Role::Answering,
                TransportErrorCode::STREAM_LIMIT_ERROR,
            );
        }
    }

    /// Verifies: REQ-QUIC-19, REQ-QUIC-3. Technique: partition. Oracle: specification.
    ///
    /// The starting end grants its peer no stream: a stream the answering
    /// end opens, of either kind, is a `STREAM_LIMIT_ERROR`.
    #[test]
    fn the_starting_end_takes_no_stream_of_its_peer() {
        for opened in [
            StreamId::new(Side::Server, Dir::Bi, 0),
            StreamId::new(Side::Server, Dir::Uni, 0),
        ] {
            let mut linked = Linked::connected(12).expect("the pair connects");
            linked.deliver(Role::Starting, &stream_frame(opened, 0, b"unasked"));
            assert_closed_with(
                &linked,
                Role::Starting,
                TransportErrorCode::STREAM_LIMIT_ERROR,
            );
        }
    }

    /// Verifies: REQ-QUIC-19, REQ-QUIC-3, REQ-QUIC-4. Technique: boundary. Oracle: specification.
    ///
    /// Data up to the end of the window, 16 KiB, is taken on the one
    /// stream; one byte past it is a `FLOW_CONTROL_ERROR` (RFC 9000
    /// section 4.1), so that a keyholder that never lets the stream be read
    /// holds at most the window of the answering end.
    #[test]
    fn stream_data_past_the_window_of_16_kibibytes_is_a_flow_control_error() {
        let stream = StreamId::new(Side::Client, Dir::Bi, 0);
        let window = u64::from(WINDOW);
        for (offset, past) in [(window - 1, false), (window, true)] {
            let mut linked = Linked::connected(13).expect("the pair connects");
            linked.deliver(Role::Answering, &stream_frame(stream, offset, &[7]));
            if past {
                assert_closed_with(
                    &linked,
                    Role::Answering,
                    TransportErrorCode::FLOW_CONTROL_ERROR,
                );
            } else {
                assert!(linked.lost(Role::Answering).is_none());
                let held = linked.held(Role::Answering);
                assert!(held.within(), "{held:?}");
            }
        }
    }

    /// Verifies: REQ-QUIC-19. Technique: partition. Oracle: specification.
    ///
    /// Each end's profile holds what REQ-QUIC-19 names, where the pair
    /// cannot show it apart: the connection's window beside the stream's,
    /// which one stream never passes first, and the window of its own data
    /// unacknowledged, which the peer's stream window bounds before it --
    /// each 16 KiB -- with path MTU discovery and the spin bit off.
    #[test]
    fn each_profile_sets_its_windows_to_16_kibibytes_and_discovery_and_the_spin_bit_off() {
        for (side, streams) in [(Side::Server, 1_u32), (Side::Client, 0)] {
            let profile = crate::link::profile(side);
            let windows = (
                profile.stream_receive_window,
                profile.receive_window,
                profile.send_window,
            );
            assert_eq!(
                windows,
                (WINDOW.into(), WINDOW.into(), u64::from(WINDOW)),
                "{side:?}"
            );
            assert_eq!(profile.max_concurrent_bidi_streams, streams.into());
            assert_eq!(profile.max_concurrent_uni_streams, 0_u32.into());
            assert!(profile.mtu_discovery_config.is_none());
            assert!(!profile.allow_spin);
        }
    }
}

/// The latency spin bit (RFC 9000 section 17.4): switched off by the link's
/// profile, so that it follows no round trip, and, where allowed, kept off
/// at random on one connection in eight.
mod spin {
    use std::sync::Arc;

    use super::support::{deliver, frame, packet_with};
    use crate::{
        ClientConfig, Endpoint, Instant, Side,
        frame::FrameType,
        link,
        packet::SpaceId,
        tests::pair::{Pair, client_config, cryptography, endpoint_config, server_config},
    };

    /// The bit of a short header that spins.
    const SPIN_BIT: u8 = 0x20;

    /// Verifies: REQ-QUIC-19, REQ-QUIC-20. Technique: scenario. Oracle: specification.
    ///
    /// Under the link's profile an answering end's short headers carry a
    /// bit that follows no round trip: its peer's packets all spin the bit
    /// on, which an end that spins echoes in every packet, and the end's
    /// 32 packets after them carry it both on and off -- on each of eight
    /// connections of eight endpoints' draws.
    #[test]
    fn under_the_links_profile_the_spin_bit_follows_no_round_trip() {
        for seed in 0..8 {
            let mut server = server_config();
            server.transport_config(Arc::new(link::profile(Side::Server)));
            let mut client = ClientConfig::new(cryptography());
            client.transport_config(Arc::new(link::profile(Side::Client)));
            let config = Arc::new(endpoint_config());
            let mut pair = Pair::new_from_endpoint(
                Endpoint::seeded(config.clone(), None, true, seed),
                Endpoint::seeded(config, Some(Arc::new(server)), true, seed),
            );
            let (client_handle, server_handle) = pair.connect_with(client);
            pair.drive();
            let mut spins = Vec::new();
            for _ in 0..32 {
                let now = pair.time;
                let ping = frame(FrameType::PING, &[]);
                let datagram = packet_with(
                    pair.client_connection(client_handle),
                    now,
                    SpaceId::Data,
                    &ping,
                    SPIN_BIT,
                );
                deliver(&mut pair.server, now, &datagram);
                let client_address = pair.client.address;
                pair.server.drive_incoming(now, client_address);
                pair.server_connection(server_handle).ping();
                pair.server.drive_outgoing(now);
                spins.extend(
                    pair.server
                        .outbound
                        .drain(..)
                        .filter_map(|(_, datagram)| datagram.first().copied())
                        .filter(|first| first & 0x80 == 0)
                        .map(|first| first & SPIN_BIT != 0),
                );
            }
            assert!(
                spins.contains(&true) && spins.contains(&false),
                "seed {seed}: the spin bits {spins:?}"
            );
        }
    }

    /// Verifies: REQ-QUIC-20. Technique: property. Oracle: specification.
    ///
    /// Where the spin bit is allowed -- the transport's default -- a
    /// connection keeps it off at random: over the connections of a
    /// thousand endpoints' draws, one in sixteen at least, as RFC 9000
    /// section 17.4 asks, and not all of them.
    #[test]
    fn where_the_spin_bit_is_allowed_one_connection_in_sixteen_keeps_it_off() {
        let config = Arc::new(endpoint_config());
        let address = "[::1]:4433".parse().expect("an address");
        let now = Instant::now();
        let kept_off = (0..1_000)
            .filter(|seed| {
                let mut endpoint = Endpoint::seeded(config.clone(), None, true, *seed);
                let (_, connection) = endpoint
                    .connect(now, client_config(), address)
                    .expect("the client starts its connection");
                !connection.spin_enabled
            })
            .count();
        assert!(
            (1_000 / 16..1_000).contains(&kept_off),
            "{kept_off} of 1,000"
        );
    }
}
