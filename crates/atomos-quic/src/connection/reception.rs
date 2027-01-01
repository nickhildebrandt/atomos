// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/mod.rs`; the reception of packets
//! and frames split out, what a peer's bytes reach ending in a transport error
//! or a drop, a Retry taken as no acknowledgement of the first Initial, the
//! client's congestion control and loss recovery reset by it instead.
//!
//! The reception of a connection's packets: a datagram's coalesced packets
//! taken apart, each opened, refused as a duplicate or authenticated, and
//! its frames acted on by the state the connection is in -- the handshake's
//! Initial, Handshake and Retry packets, the 1-RTT frames of an established
//! connection, the close a closing one waits for -- and the transitions an
//! error makes (RFC 9000 sections 10, 12 and 17).

use std::{mem, net::SocketAddr};

use bytes::{Bytes, BytesMut};

use super::{
    Connection, ConnectionSide, Event, Lost, MAX_ACK_DELAY, State, packet_crypto,
    spaces::PacketSpace, state, timer::Timer,
};
use crate::{
    Dir, Frame, Instant, MAX_STREAM_COUNT, TransportError, TransportErrorCode,
    cid_queue::Unqueued,
    frame::{self, Close, NewToken},
    packet::{
        FixedLengthConnectionIdParser, Header, InitialHeader, InitialPacket, LongType, Packet,
        PartialDecode, SpaceId,
    },
    shared::{ConnectionId, EcnCodepoint, EndpointEventInner},
    transport_error::reason,
    transport_parameters::TransportParameters,
};

impl Connection {
    /// Counts an authenticated packet of `space_id`: the idle and keep-alive
    /// timers set anew, its ECN mark counted, its number owed an
    /// acknowledgement, and the spin bit taken from it.
    fn on_packet_authenticated(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        ecn: Option<EcnCodepoint>,
        packet: Option<u64>,
        spin: bool,
    ) {
        self.total_authed_packets += 1;
        self.reset_keep_alive(now);
        self.reset_idle_timeout(now, space_id);
        self.permit_idle_reset = true;
        self.receiving_ecn |= ecn.is_some();
        if let Some(codepoint) = ecn {
            let space = &mut self.spaces[space_id];
            space.ecn_counters += codepoint;

            if codepoint.is_ce() {
                space.pending_acks.set_immediate_ack_required();
            }
        }

        let Some(packet) = packet else {
            return;
        };
        if self.side.is_server()
            && self.spaces[SpaceId::Initial].crypto.is_some()
            && space_id == SpaceId::Handshake
        {
            // A server stops sending and processing Initial packets when it receives its first Handshake packet.
            self.discard_space(now, SpaceId::Initial);
        }
        let space = &mut self.spaces[space_id];
        space.pending_acks.insert_one(packet, now);
        if packet >= space.rx_packet {
            space.rx_packet = packet;
            // Update outgoing spin bit, inverting iff we're the client
            self.spin = self.side.is_client() ^ spin;
        }
    }

    /// Handle the already-decrypted first packet from the client
    ///
    /// Decrypting the first packet in the `Endpoint` allows stateless packet handling to be more
    /// efficient.
    ///
    /// # Errors
    ///
    /// The error that ends the connection where the packet's frames break
    /// the protocol.
    pub(crate) fn handle_first_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        packet_number: u64,
        packet: InitialPacket,
        remaining: Option<BytesMut>,
    ) -> Result<(), Lost> {
        debug_assert!(self.side.is_server());
        let len = packet.header_data.len() + packet.payload.len();
        self.path.total_recvd = len as u64;

        // The endpoint hands the first packet to the server's connection it
        // just made (`Connection::new`), in its handshake still; every
        // Initial after must carry the same token.
        self.state = State::Handshake(state::Handshake {
            rem_cid_set: true,
            expected_token: packet.header.token.clone(),
            client_hello: None,
        });

        self.on_packet_authenticated(now, SpaceId::Initial, ecn, Some(packet_number), false);

        self.process_decrypted_packet(now, remote, Some(packet_number), packet.into())?;
        // A first packet that closes -- a client that closed before it sent
        // anything else -- moves the connection to draining as any later
        // packet does, its close timer set, rather than leaving it to its
        // idle timeout (quinn 6e62fda9, after 0.11.19). The connection was
        // in its handshake, neither closed nor drained.
        self.after_packet(now, remote, false, false);
        if let Some(data) = remaining {
            self.handle_coalesced(now, remote, ecn, data);
        }

        Ok(())
    }

    /// Takes the packets coalesced after a datagram's first: each read
    /// and handled in turn, the rest dropped at the first that cannot be
    /// read (RFC 9000 section 12.2).
    pub(super) fn handle_coalesced(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
    ) {
        self.path.total_recvd = self.path.total_recvd.saturating_add(data.len() as u64);
        let mut remaining = Some(data);
        while let Some(data) = remaining {
            let Ok((partial_decode, rest)) = PartialDecode::new(
                data,
                &FixedLengthConnectionIdParser::new(self.local_cid_state.cid_len()),
                &[self.version],
                self.endpoint_config.grease_quic_bit,
            ) else {
                return;
            };
            remaining = rest;
            self.handle_decode(now, remote, ecn, partial_decode);
        }
    }

    /// Removes the header protection of one packet and handles it; a
    /// packet whose header does not open is dropped.
    ///
    /// A client keeps up to [`MAX_PACKETS_AHEAD_OF_KEYS`] packets of a
    /// space whose keys it has not yet -- a server's Handshake packet that
    /// overtook the Initial that brings its keys -- and handles each once a
    /// packet brought them, as RFC 9000 section 5.2.1 allows, where
    /// dropping it would wait for the server's probe timeout, about three
    /// round trips (quinn 3d5ea8ee, after 0.11.19).
    pub(super) fn handle_decode(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        partial_decode: PartialDecode,
    ) {
        if self.side.is_client()
            && partial_decode
                .space()
                .is_some_and(|space| space > self.highest_space)
            && self.packets_ahead_of_keys.len() < MAX_PACKETS_AHEAD_OF_KEYS
        {
            self.packets_ahead_of_keys.push(PacketAheadOfKeys {
                remote,
                ecn,
                packet: partial_decode,
            });
            return;
        }

        if let Some(decoded) = packet_crypto::unprotect_header(
            partial_decode,
            &self.spaces,
            self.peer_params.stateless_reset_token,
        ) {
            self.handle_packet(now, remote, ecn, decoded.packet, decoded.stateless_reset);
        }

        // The packet handled may have brought the keys of those kept.
        for kept in mem::take(&mut self.packets_ahead_of_keys) {
            if kept.packet.space() > Some(self.highest_space) {
                self.packets_ahead_of_keys.push(kept);
            } else {
                self.handle_decode(now, kept.remote, kept.ecn, kept.packet);
            }
        }
    }

    /// Opens one packet and acts on it: a duplicate, an unauthenticated
    /// packet below the integrity limit and a packet the state cannot take
    /// are dropped; an error moves the connection to the state it calls
    /// for, and the close owed is sent to the path's address alone.
    fn handle_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        packet: Option<Packet>,
        stateless_reset: bool,
    ) {
        self.stats.udp_rx.ios += 1;

        if self.is_handshaking() && remote != self.path.remote {
            return;
        }

        let was_closed = self.state.is_closed();
        let was_drained = self.state.is_drained();

        let decrypted = match packet {
            None => Err(None),
            Some(mut packet) => self
                .decrypt_packet(now, &mut packet)
                .map(move |number| (packet, number)),
        };
        let result = match decrypted {
            _ if stateless_reset => Err(Lost::Reset),
            Err(Some(error)) => Err(error.into()),
            Err(None) => {
                self.authentication_failures += 1;
                // The highest space always holds its keys: they come with it
                // (`upgrade_crypto`). Without them nothing is counted.
                let limit = self.spaces[self.highest_space]
                    .crypto
                    .as_ref()
                    .map_or(u64::MAX, |keys| keys.packet.local.integrity_limit());
                if self.authentication_failures <= limit {
                    return;
                }
                Err(TransportError::AEAD_LIMIT_REACHED(reason::INTEGRITY_LIMIT).into())
            }
            Ok((packet, number)) => {
                let space = packet.header.space();
                if number.is_some_and(|number| self.spaces[space].dedup.insert(number)) {
                    return;
                }
                // A 1-RTT packet opens only under the 1-RTT keys, which come
                // with the handshake's completion
                // (`crypto::Session::write_handshake`): none is read before.
                debug_assert!(
                    !(self.state.is_handshake() && packet.header.is_short()),
                    "a 1-RTT packet opened during the handshake"
                );
                if let Header::Initial(InitialHeader { ref token, .. }) = packet.header
                    && let State::Handshake(ref handshake) = self.state
                    && self.side.is_server()
                    && token != &handshake.expected_token
                {
                    // Clients must send the same retry token in every Initial. Initial
                    // packets can be spoofed, so we discard rather than killing the
                    // connection.
                    return;
                }

                if !self.state.is_closed() {
                    let spin = match packet.header {
                        Header::Short { spin, .. } => spin,
                        _ => false,
                    };
                    self.on_packet_authenticated(now, space, ecn, number, spin);
                }

                self.process_decrypted_packet(now, remote, number, packet)
            }
        };

        // State transitions for error cases
        if let Err(connection_error) = result {
            self.enter_error_state(connection_error);
        }
        self.after_packet(now, remote, was_closed, was_drained);
    }

    /// Follows what a packet did to the connection's state, `was_closed`
    /// and `was_drained` before it: closed by it, every timer stopped and
    /// the closing or draining period set (RFC 9000 section 10.2); drained
    /// by it, the endpoint told; closed by this end, a `CONNECTION_CLOSE`
    /// owed to the path's peer.
    fn after_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        was_closed: bool,
        was_drained: bool,
    ) {
        if !was_closed && self.state.is_closed() {
            self.close_common();
            if !self.state.is_drained() {
                self.set_close_timer(now);
            }
        }
        if !was_drained && self.state.is_drained() {
            self.endpoint_events.push_back(EndpointEventInner::Drained);
            // Close timer may have been started previously, e.g. if we sent a close and got a
            // stateless reset in response
            self.timers.stop(Timer::Close);
        }

        // Transmit CONNECTION_CLOSE if necessary
        if let State::Closed(_) = self.state {
            self.close = remote == self.path.remote;
        }
    }

    /// Keeps `error`, which a received packet caused, for the application,
    /// and moves the connection to the state it calls for: closing to
    /// answer it, draining after a version mismatch, drained after a
    /// stateless reset or a broken integrity limit.
    fn enter_error_state(&mut self, error: Lost) {
        self.error = Some(error.clone());
        // A packet's error is a transport error, a version mismatch or a
        // reset: a peer's close is taken as its frame is read, and no packet
        // times out or closes the connection locally. Those fall with the
        // states nothing more is sent in.
        self.state = match error {
            Lost::TransportError(error) if error.code != TransportErrorCode::AEAD_LIMIT_REACHED => {
                State::closed(error)
            }
            Lost::VersionMismatch | Lost::ApplicationClosed(_) | Lost::ConnectionClosed(_) => {
                State::Draining
            }
            Lost::Reset | Lost::TransportError(_) | Lost::TimedOut | Lost::LocallyClosed => {
                State::Drained
            }
        };
    }

    /// Acts on an opened packet by the state the connection is in.
    fn process_decrypted_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        number: Option<u64>,
        packet: Packet,
    ) -> Result<(), Lost> {
        match self.state {
            State::Established => {
                match (packet.header.space(), number) {
                    (SpaceId::Data, Some(number)) => {
                        self.process_payload(now, remote, number, packet)?;
                    }
                    (SpaceId::Initial | SpaceId::Handshake, _) if packet.header.has_frames() => {
                        self.process_early_payload(now, packet)?;
                    }
                    // A Retry or a Version Negotiation, which has no frames,
                    // is not acted on once the handshake is complete; a 1-RTT
                    // packet is protected and so always has a number.
                    _ => {}
                }
                return Ok(());
            }
            State::Closed(_) => {
                for result in frame::Iter::new(packet.payload.freeze())? {
                    // A frame that cannot be read is passed over: a closing
                    // connection waits for the peer's close alone.
                    let Ok(frame) = result else {
                        continue;
                    };
                    self.stats.frame_rx.record(&frame);

                    if let Frame::Close(_) = frame {
                        self.state = State::Draining;
                        break;
                    }
                }
                return Ok(());
            }
            State::Draining | State::Drained => return Ok(()),
            State::Handshake(_) => {}
        }

        match packet.header {
            Header::Retry {
                src_cid: rem_cid, ..
            } => self.process_retry(now, rem_cid, packet),
            Header::Long {
                ty: LongType::Handshake,
                src_cid: rem_cid,
                ..
            } => self.process_handshake_packet(now, rem_cid, packet),
            Header::Initial(InitialHeader {
                src_cid: rem_cid, ..
            }) => self.process_initial_packet(now, rem_cid, packet),
            // A client discards a Version Negotiation after the first packet
            // it took (RFC 9000 section 6.2), the packet itself counted.
            Header::VersionNegotiate { .. } if self.total_authed_packets <= 1 => {
                let supported = packet
                    .payload
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|version| self.version == u32::from_be_bytes(*version));
                if supported {
                    return Ok(());
                }
                Err(Lost::VersionMismatch)
            }
            // That, a 0-RTT packet -- no end has 0-RTT keys, so none opens --
            // and a short header, which was dropped as it came during the
            // handshake (`handle_packet`), are not acted on.
            Header::VersionNegotiate { .. }
            | Header::Long {
                ty: LongType::ZeroRtt,
                ..
            }
            | Header::Short { .. } => Ok(()),
        }
    }

    /// Takes a server's Retry on a client in its handshake: its source ID
    /// the peer's from now, the Initial keys made anew for it, and the first
    /// flight sent again with the Retry's token (RFC 9000 section 17.2.5.2).
    /// A Retry after the first packet, one whose source ID is the
    /// destination ID of the client's first Initial, an empty one and one
    /// whose tag does not hold are dropped.
    fn process_retry(
        &mut self,
        now: Instant,
        rem_cid: ConnectionId,
        packet: Packet,
    ) -> Result<(), Lost> {
        if self.side.is_server() {
            return Err(TransportError::PROTOCOL_VIOLATION(reason::RETRY_FROM_CLIENT).into());
        }

        // - After the client has received and processed an Initial or Retry
        //   packet from the server, it MUST discard any subsequent Retry
        //   packets that it receives.
        // - A client MUST discard a Retry packet with a zero-length Retry Token
        //   field.
        // - Clients MUST discard Retry packets that have a Retry Integrity Tag
        //   that cannot be validated
        // - A client MUST discard a Retry packet that contains a Source
        //   Connection ID field that is identical to the Destination
        //   Connection ID field of its Initial packet (section 17.2.5.1).
        // A client keeps its first flight, to send again, until a Retry came.
        if self.total_authed_packets <= 1
            && rem_cid != self.initial_dst_cid
            && packet.payload.len() > 16 // token + 16 byte tag
            && self.crypto.is_valid_retry(
                &self.rem_cids.active(),
                &packet.header_data,
                &packet.payload,
            )
            && let State::Handshake(ref mut handshake) = self.state
            && let Some(client_hello) = handshake.client_hello.take()
        {
            self.take_retry(now, rem_cid, packet, client_hello)?;
        }
        Ok(())
    }

    /// Takes the Retry `packet` from `rem_cid`, which holds: the Initial
    /// keys made anew for its source ID and `client_hello` queued again,
    /// with the Retry's token.
    fn take_retry(
        &mut self,
        now: Instant,
        rem_cid: ConnectionId,
        packet: Packet,
        client_hello: Bytes,
    ) -> Result<(), Lost> {
        self.retry_src_cid = Some(rem_cid);
        self.rem_cids.update_initial_cid(rem_cid);
        self.rem_handshake_cid = rem_cid;

        // A Retry is no acknowledgement: the client resets its congestion
        // control and loss recovery, its timers included (RFC 9002 section
        // 6.3), and the Initials sent before it are cleaned up, none taken
        // as acknowledged.
        self.path.reset(now, &self.config);
        self.pto_count = 0;
        self.discard_space(now, SpaceId::Initial);
        let initial = self.crypto.initial_keys(&rem_cid, self.side.side()).ok_or(
            TransportError::INTERNAL_ERROR(reason::NO_INITIAL_KEYS_AFTER_RETRY),
        )?;
        self.spaces[SpaceId::Initial] = PacketSpace {
            crypto: Some(initial),
            next_packet_number: self.spaces[SpaceId::Initial].next_packet_number,
            crypto_offset: client_hello.len() as u64,
            ..PacketSpace::new(now)
        };
        self.spaces[SpaceId::Initial]
            .pending
            .crypto
            .push_back(frame::Crypto {
                offset: 0,
                data: client_hello,
            });

        // Only a client takes a Retry (`process_retry`): every Initial it
        // sends from now carries the Retry's token.
        let token_len = packet.payload.len() - 16;
        self.side = ConnectionSide::Client {
            token: packet.payload.freeze().split_to(token_len),
        };
        self.state = State::Handshake(state::Handshake {
            expected_token: Bytes::new(),
            rem_cid_set: false,
            client_hello: None,
        });
        Ok(())
    }

    /// Takes a Handshake packet of the peer's handshake ID: its frames, and
    /// once the handshake is complete the peer's transport parameters on a
    /// client or `HANDSHAKE_DONE` queued on a server, and the connection
    /// established.
    fn process_handshake_packet(
        &mut self,
        now: Instant,
        rem_cid: ConnectionId,
        packet: Packet,
    ) -> Result<(), Lost> {
        if rem_cid != self.rem_handshake_cid {
            return Ok(());
        }
        self.on_path_validated();

        self.process_early_payload(now, packet)?;
        if self.state.is_closed() {
            return Ok(());
        }

        if self.crypto.is_handshaking() {
            return Ok(());
        }

        if self.side.is_client() {
            // Client-only because server params were set from the client's Initial
            let params = self.peer_transport_parameters()?;

            // A server may send no reset token (RFC 9000 section 18.2); an
            // atomos server always sends one.
            let remote = self.path.remote;
            let reset_token = params.stateless_reset_token;
            self.endpoint_events
                .extend(reset_token.map(|token| EndpointEventInner::ResetToken(remote, token)));
            self.handle_peer_params(params)?;
            self.issue_first_cids(now);
        } else {
            // Server-only
            self.spaces[SpaceId::Data].pending.handshake_done = true;
            self.discard_space(now, SpaceId::Handshake);
        }

        self.events.push_back(Event::Connected);
        self.state = State::Established;
        Ok(())
    }

    /// Takes an Initial packet: on the first the peer's source ID kept as
    /// its handshake ID, later ones of another ID dropped; on a server the
    /// client's transport parameters once its keys moved past Initial.
    fn process_initial_packet(
        &mut self,
        now: Instant,
        rem_cid: ConnectionId,
        packet: Packet,
    ) -> Result<(), Lost> {
        if let State::Handshake(ref mut handshake) = self.state
            && !handshake.rem_cid_set
        {
            handshake.rem_cid_set = true;
            self.rem_cids.update_initial_cid(rem_cid);
            self.rem_handshake_cid = rem_cid;
            self.orig_rem_cid = rem_cid;
        } else if rem_cid != self.rem_handshake_cid {
            return Ok(());
        }

        let starting_space = self.highest_space;
        self.process_early_payload(now, packet)?;

        if self.side.is_server()
            && starting_space == SpaceId::Initial
            && self.highest_space != SpaceId::Initial
        {
            let params = self.peer_transport_parameters()?;
            self.handle_peer_params(params)?;
            self.issue_first_cids(now);
        }
        Ok(())
    }

    /// The peer's transport parameters, which its handshake must carry.
    fn peer_transport_parameters(&self) -> Result<TransportParameters, TransportError> {
        let missing = TransportError {
            // TLS's missing_extension alert (RFC 9001 section 8.2).
            code: TransportErrorCode::crypto(0x6d),
            frame: None,
            reason: reason::PARAMETERS_MISSING.into(),
        };
        self.crypto.transport_parameters()?.ok_or(missing)
    }

    /// Process an Initial or Handshake packet payload
    fn process_early_payload(
        &mut self,
        now: Instant,
        packet: Packet,
    ) -> Result<(), TransportError> {
        debug_assert_ne!(packet.header.space(), SpaceId::Data);
        let mut ack_eliciting = false;
        for result in frame::Iter::new(packet.payload.freeze())? {
            let frame = result?;
            self.stats.frame_rx.record(&frame);
            ack_eliciting |= frame.is_ack_eliciting();

            // Process frames
            match frame {
                Frame::Padding | Frame::Ping => {}
                Frame::Crypto(frame) => {
                    self.read_crypto(packet.header.space(), &frame)?;
                }
                Frame::Ack(ack) => {
                    self.on_ack_received(now, packet.header.space(), &ack)?;
                }
                // An application's CONNECTION_CLOSE (type 0x1d) comes only in
                // 0-RTT and 1-RTT packets (RFC 9000 section 12.4, table 3):
                // here it falls to the refusal below.
                Frame::Close(reason @ Close::Connection(_)) => {
                    self.error = Some(reason.into());
                    self.state = State::Draining;
                    return Ok(());
                }
                _ => {
                    let mut error = TransportError::PROTOCOL_VIOLATION(reason::FRAME_IN_HANDSHAKE);
                    error.frame = Some(frame.ty());
                    return Err(error);
                }
            }
        }

        if ack_eliciting {
            // In the initial and handshake spaces, ACKs must be sent immediately
            self.spaces[packet.header.space()]
                .pending_acks
                .set_immediate_ack_required();
        }

        self.write_crypto()
    }

    /// Acts on the frames of a 1-RTT packet numbered `number` from
    /// `remote`; a peer's close drains the connection, and a non-probing
    /// packet of the highest number from another address moves a server
    /// that allows migration to it (RFC 9000 section 9.3).
    fn process_payload(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        number: u64,
        packet: Packet,
    ) -> Result<(), TransportError> {
        let payload = packet.payload.freeze();
        let mut is_probing_packet = true;
        let mut close = None;
        let mut ack_eliciting = false;
        for result in frame::Iter::new(payload)? {
            let frame = result?;
            self.stats.frame_rx.record(&frame);
            ack_eliciting |= frame.is_ack_eliciting();

            // Check whether this could be a probing packet
            if !matches!(
                frame,
                Frame::Padding
                    | Frame::PathChallenge(_)
                    | Frame::PathResponse(_)
                    | Frame::NewConnectionId(_)
            ) {
                is_probing_packet = false;
            }
            if let Some(reason) = self.process_frame(now, remote, number, frame)? {
                close = Some(reason);
            }
        }

        let space = &mut self.spaces[SpaceId::Data];
        if space
            .pending_acks
            .packet_received(now, number, ack_eliciting, &space.dedup)
        {
            self.timers.set(Timer::MaxAckDelay, now + MAX_ACK_DELAY);
            self.next_bundled_ack_time = Some(now);
        }

        // Issue stream ID credit due to ACKs of outgoing finish/resets and incoming finish/resets
        // on stopped streams. Incoming finishes/resets on open streams are not handled here as they
        // are only freed, and hence only issue credit, once the application has been notified
        // during a read on the stream.
        let pending = &mut self.spaces[SpaceId::Data].pending;
        self.streams.queue_max_stream_id(pending);

        if let Some(reason) = close {
            self.error = Some(reason.into());
            self.state = State::Draining;
            self.close = true;
        }

        // A client, and a server that forbids migration, dropped the
        // datagrams of other addresses as they came (`handle_event`).
        if remote != self.path.remote
            && !is_probing_packet
            && number == self.spaces[SpaceId::Data].rx_packet
            && self.side.remote_may_migrate()
        {
            self.migrate(now, remote)?;
            // Break linkability, if possible
            self.update_rem_cid();
            self.spin = false;
        }

        Ok(())
    }

    /// Acts on one frame of the 1-RTT packet numbered `number` from
    /// `remote`; answers the peer's close where the frame is one.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm for each frame type RFC 9000 section 19 defines, each the frame's \
                  checks and the state it changes"
    )]
    fn process_frame(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        number: u64,
        frame: Frame,
    ) -> Result<Option<Close>, TransportError> {
        match frame {
            Frame::Crypto(frame) => {
                self.read_crypto(SpaceId::Data, &frame)?;
            }
            Frame::Stream(frame) => {
                if self.streams.received(frame)?.should_transmit() {
                    self.spaces[SpaceId::Data].pending.max_data = true;
                }
            }
            Frame::Ack(ack) => {
                self.on_ack_received(now, SpaceId::Data, &ack)?;
            }
            Frame::Padding | Frame::Ping | Frame::DataBlocked { .. } => {}
            Frame::Close(reason) => return Ok(Some(reason)),
            Frame::PathChallenge(token) => {
                self.path_responses.push(number, token, remote);
                if remote == self.path.remote {
                    // PATH_CHALLENGE on active path, possible off-path packet forwarding
                    // attack. Send a non-probing packet to recover the active path.
                    self.ping();
                }
            }
            Frame::PathResponse(token) => {
                let validates = self.path.challenge == Some(token) && remote == self.path.remote;
                if validates {
                    self.timers.stop(Timer::PathValidation);
                    self.path.challenge = None;
                    self.path.validated = true;
                }
                // A path is challenged only after a migration, which kept the
                // path before it (`migrate`): no longer probed once the new
                // one holds.
                if validates && let Some((_, ref mut prev_path)) = self.prev_path {
                    prev_path.challenge = None;
                    prev_path.challenge_pending = false;
                }
            }
            Frame::MaxData(bytes) => {
                self.streams.received_max_data(bytes);
            }
            Frame::MaxStreamData { id, offset } => {
                self.streams.received_max_stream_data(id, offset)?;
            }
            Frame::MaxStreams { dir, count } => {
                self.streams.received_max_streams(dir, count)?;
            }
            Frame::ResetStream(frame) => {
                if self.streams.received_reset(frame)?.should_transmit() {
                    self.spaces[SpaceId::Data].pending.max_data = true;
                }
            }
            Frame::StreamDataBlocked { id, .. } => {
                if id.initiator() == self.side.side() && id.dir() == Dir::Uni {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        reason::BLOCKED_ON_SEND_ONLY,
                    ));
                }
            }
            Frame::StreamsBlocked { limit, .. } => {
                if limit > MAX_STREAM_COUNT {
                    return Err(TransportError::FRAME_ENCODING_ERROR(
                        reason::STREAM_COUNT_UNREPRESENTABLE,
                    ));
                }
            }
            Frame::StopSending(frame::StopSending { id, error_code }) => {
                if id.initiator() != self.side.side() {
                    if id.dir() == Dir::Uni {
                        return Err(TransportError::STREAM_STATE_ERROR(
                            reason::STOP_SENDING_ON_RECEIVE_ONLY,
                        ));
                    }
                } else if self.streams.is_local_unopened(id) {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        reason::STOP_SENDING_UNOPENED,
                    ));
                }
                self.streams.received_stop_sending(id, error_code)?;
            }
            Frame::RetireConnectionId { sequence } => {
                let allow_more_cids = self
                    .local_cid_state
                    .on_cid_retirement(sequence, self.peer_params.issue_cids_limit())?;
                self.endpoint_events
                    .push_back(EndpointEventInner::RetireConnectionId(
                        now,
                        sequence,
                        allow_more_cids,
                    ));
            }
            Frame::NewConnectionId(frame) => self.process_new_connection_id(frame)?,
            // A server's token for a later connection is not kept: an
            // atomos client stores none (RFC 9000 section 8.1.3, a
            // MAY), and the next connection is validated by a Retry.
            Frame::NewToken(NewToken { token }) => {
                if self.side.is_server() {
                    return Err(TransportError::PROTOCOL_VIOLATION(
                        reason::NEW_TOKEN_FROM_CLIENT,
                    ));
                }
                if token.is_empty() {
                    return Err(TransportError::FRAME_ENCODING_ERROR(reason::EMPTY_TOKEN));
                }
            }
            Frame::HandshakeDone => {
                if self.side.is_server() {
                    return Err(TransportError::PROTOCOL_VIOLATION(
                        reason::HANDSHAKE_DONE_FROM_CLIENT,
                    ));
                }
                if self.spaces[SpaceId::Handshake].crypto.is_some() {
                    self.discard_space(now, SpaceId::Handshake);
                }
            }
        }
        Ok(None)
    }

    /// Takes a connection ID the peer issued: kept for a later path, the
    /// IDs below its retire-prior-to retired, and the ID retired at once
    /// where the peer asked for that already (RFC 9000 section 19.15).
    fn process_new_connection_id(
        &mut self,
        frame: frame::NewConnectionId,
    ) -> Result<(), TransportError> {
        if self.rem_cids.active().is_empty() {
            return Err(TransportError::PROTOCOL_VIOLATION(
                reason::NEW_ID_WITHOUT_IDS,
            ));
        }
        // A frame retiring beyond its own sequence number was refused as it
        // was read, a FRAME_ENCODING_ERROR (RFC 9000 section 19.15).
        match self.rem_cids.insert(frame) {
            Ok(None) => {}
            Ok(Some((retired, reset_token))) => {
                self.spaces[SpaceId::Data].pending.retire_cids(retired)?;
                self.set_reset_token(reset_token);
            }
            Err(Unqueued::ExceedsLimit) => {
                return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(""));
            }
            Err(Unqueued::Retired) => {
                // RETIRE_CONNECTION_ID might not have been previously sent if e.g. a
                // range of connection IDs larger than the active connection ID limit
                // was retired all at once via retire_prior_to.
                self.spaces[SpaceId::Data]
                    .pending
                    .retire_cids(frame.sequence..frame.sequence.saturating_add(1))?;
                return Ok(());
            }
        }

        if self.side.is_server() && self.rem_cids.active_seq() == 0 {
            // We're a server still using the initial remote CID for the client, so
            // let's switch immediately to enable clientside stateless resets.
            self.update_rem_cid();
        }
        Ok(())
    }
}

/// A packet that came before the keys of its packet number space, kept
/// until a packet brings them (`Connection::handle_decode`).
pub(super) struct PacketAheadOfKeys {
    /// Where it came from.
    remote: SocketAddr,
    /// Its explicit congestion notification.
    ecn: Option<EcnCodepoint>,
    /// The packet, its header protection on.
    packet: PartialDecode,
}

/// The most packets a client keeps ahead of their keys: a server's first
/// flight, a datagram or two, with room to spare; more are dropped, as
/// they were before any was kept.
const MAX_PACKETS_AHEAD_OF_KEYS: usize = 4;
