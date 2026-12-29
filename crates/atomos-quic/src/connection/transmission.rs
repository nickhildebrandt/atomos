// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/mod.rs, the transmission of
// packets), under the MIT licence or the Apache License 2.0; its notice is in
// this crate's ATTRIBUTION.md. Adopted and changed for atomos as decision 0382
// records.

//! The transmission of a connection's packets: which spaces have something
//! to send, how packets are coalesced into datagrams and datagrams batched
//! for segmentation offload within the congestion window, the pacing and the
//! anti-amplification limit, and which frames fill each packet in turn
//! (RFC 9000 sections 12.2, 13 and 14; RFC 9002 section 7).

use std::{cmp, mem, net::SocketAddr};

use bytes::Bytes;

use super::{
    Connection, ConnectionStats, Event, State,
    packet_builder::PacketBuilder,
    spaces::{PacketSpace, SendableFrames, ThinRetransmits},
    state,
    streams::StreamsState,
    timer::Timer,
};
use crate::{
    Duration, Instant, MAX_CID_SIZE, MIN_INITIAL_SIZE, TIMER_GRANULARITY, Transmit,
    TransportErrorCode, VarInt,
    coding::WriteCoded,
    frame::{self, Datagram, FrameStruct, NewConnectionId, StreamMetaVec},
    packet::{PacketNumber, SpaceId},
    shared::EcnCodepoint,
    transport_parameters::TransportParameters,
};

impl Connection {
    /// Returns packets to transmit
    ///
    /// Connections should be polled for transmit after:
    /// - the application performed some I/O on the connection
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    ///
    /// `max_datagrams` specifies how many datagrams can be returned inside a
    /// single Transmit using GSO. This must be at least 1.
    ///
    /// # Panics
    ///
    /// Where `max_datagrams` is 0: the caller's error.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one loop assembles a batch of datagrams, its state -- the builder, the \
                  capacity, the padding owed -- carried from space to space in its locals"
    )]
    pub fn poll_transmit(
        &mut self,
        now: Instant,
        max_datagrams: usize,
        buffer: &mut Vec<u8>,
    ) -> Option<Transmit> {
        assert!(
            max_datagrams != 0,
            "a transmission holds at least one datagram"
        );
        let max_datagrams = if self.config.enable_segmentation_offload {
            max_datagrams
        } else {
            1
        };

        let mut num_datagrams = 0;
        // Position in `buffer` of the first byte of the current UDP datagram. When coalescing QUIC
        // packets, this can be earlier than the start of the current QUIC packet.
        let mut datagram_start = 0;
        let mut segment_size = usize::from(self.path.current_mtu());
        // The peer's maximum UDP payload size can reduce the path MTU below our configured minimum.
        let min_mtu = Ord::min(self.config.min_mtu, self.path.current_mtu());

        if let Some(challenge) = self.send_path_challenge(now, buffer) {
            return Some(challenge);
        }

        // If we need to send a probe, make sure we have something to send.
        for space in SpaceId::iter() {
            let request_immediate_ack =
                space == SpaceId::Data && self.peer_supports_ack_frequency();
            self.spaces[space].maybe_queue_probe(request_immediate_ack, &self.streams);
        }

        // Check whether we need to send a close message
        let close = match self.state {
            State::Drained => {
                self.app_limited = true;
                return None;
            }
            State::Draining | State::Closed(_) => {
                // self.close is only reset once the associated packet had been
                // encoded successfully
                if !self.close {
                    self.app_limited = true;
                    return None;
                }
                true
            }
            _ => false,
        };

        // Check whether we need to send an ACK_FREQUENCY frame
        if let Some(config) = &self.config.ack_frequency_config {
            self.spaces[SpaceId::Data].pending.ack_frequency = self
                .ack_frequency
                .should_send_ack_frequency(self.path.rtt.get(), config, &self.peer_params)
                && self.highest_space == SpaceId::Data
                && self.peer_supports_ack_frequency();
        }

        // Reserving capacity can provide more capacity than we asked for. However, we are not
        // allowed to write more than `segment_size`. Therefore the maximum capacity is tracked
        // separately.
        let mut buffer_capacity = 0;

        let mut coalesce = true;
        let mut builder_storage: Option<PacketBuilder> = None;
        let mut sent_frames = None;
        let mut pad_datagram = false;
        let mut pad_datagram_to_mtu = false;
        // Whether something other than the application held sending back:
        // the window, the pacer or the anti-amplification limit.
        let mut congestion_blocked = false;
        let mut window_blocked = false;

        // Iterate over all spaces and find data to send
        let mut space_index = 0;
        let spaces = [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data];
        // This loop will potentially spend multiple iterations in the same `SpaceId`,
        // so we cannot trivially rewrite it to take advantage of `SpaceId::iter()`.
        while let Some(&space_id) = spaces.get(space_index) {
            // Number of bytes available for frames if this is a 1-RTT packet. We're guaranteed to
            // be able to send an individual frame at least this large in the next 1-RTT
            // packet. This could be generalized to support every space, but it's only needed to
            // handle large fixed-size frames, which only exist in 1-RTT (application datagrams). We
            // don't account for coalesced packets potentially occupying space because frames can
            // always spill into the next datagram.
            let next_number = self.packet_number_filter.peek(&self.spaces[SpaceId::Data]);
            let frame_space_1rtt =
                segment_size.saturating_sub(self.predict_1rtt_overhead(Some(next_number)));

            // Is there data or a close message to send in this space?
            let can_send = self.space_can_send(space_id, frame_space_1rtt);
            if can_send.is_empty() && (!close || self.spaces[space_id].crypto.is_none()) {
                space_index += 1;
                continue;
            }

            let mut ack_eliciting = !self.spaces[space_id].pending.is_empty(&self.streams)
                || self.spaces[space_id].ping_pending
                || self.spaces[space_id].immediate_ack_pending;
            if space_id == SpaceId::Data {
                ack_eliciting |= self.can_send_1rtt(frame_space_1rtt);
            }

            pad_datagram_to_mtu |= space_id == SpaceId::Data && self.config.pad_to_mtu;

            // Can we append more data into the current buffer?
            // It is not safe to assume that `buffer.len()` is the end of the data,
            // since the last packet might not have been finished.
            let buffer_end = if let Some(builder) = &builder_storage {
                buffer.len().max(builder.min_size) + builder.tag_len
            } else {
                buffer.len()
            };

            // A space without keys has nothing to send (`space_can_send`)
            // and was passed over above.
            let tag_len = self.spaces[space_id]
                .crypto
                .as_ref()
                .map_or(0, |crypto| crypto.packet.local.tag_len());
            // A packet is coalesced into the datagram of the one before,
            // which is then finished as it stands.
            let coalescing = coalesce && buffer_capacity - buffer_end >= MIN_PACKET_SPACE + tag_len;
            if coalescing && let Some(builder) = builder_storage.take() {
                builder.finish_and_track(now, self, sent_frames.take(), buffer);
            } else {
                // We need to send 1 more datagram and extend the buffer for that.

                // Is 1 more datagram allowed?
                if num_datagrams >= max_datagrams {
                    // No more datagrams allowed
                    break;
                }

                // Anti-amplification is only based on `total_sent`, which gets
                // updated at the end of this method. Therefore we pass the amount
                // of bytes for datagrams that are already created, as well as 1 byte
                // for starting another datagram. If there is any anti-amplification
                // budget left, we always allow a full MTU to be sent
                // (see https://github.com/quinn-rs/quinn/issues/1082)
                if self
                    .path
                    .anti_amplification_blocked(segment_size as u64 * (num_datagrams as u64) + 1)
                {
                    congestion_blocked = true;
                    break;
                }

                // Congestion control and pacing checks. Loss probes pass
                // both: blocked by congestion, they could deadlock the
                // connection (RFC 9002 section 7.5).
                if ack_eliciting && self.spaces[space_id].loss_probes == 0 {
                    // Assume the current packet will get padded to fill the segment
                    let untracked_bytes = if let Some(builder) = &builder_storage {
                        buffer_capacity - builder.partial_encode.start
                    } else {
                        0
                    } as u64;
                    debug_assert!(untracked_bytes <= segment_size as u64);

                    let bytes_to_send = segment_size as u64 + untracked_bytes;
                    if self.path.in_flight.bytes + bytes_to_send >= self.path.congestion.window() {
                        space_index += 1;
                        congestion_blocked = true;
                        window_blocked = true;
                        // We continue instead of breaking here in order to avoid
                        // blocking loss probes queued for higher spaces.
                        continue;
                    }

                    // Check whether the next datagram is blocked by pacing
                    let pacing = self.path.congestion.pacing(&self.path.rtt);
                    if let Some(delay) = self.path.pacing.delay(pacing, bytes_to_send, now) {
                        self.timers.set(Timer::Pacing, delay);
                        congestion_blocked = true;
                        break;
                    }
                }

                // Finish current packet
                if let Some(mut builder) = builder_storage.take() {
                    if pad_datagram {
                        builder.pad_to(min_mtu);
                    }

                    if num_datagrams > 1 || pad_datagram_to_mtu {
                        // If too many padding bytes would be required to continue the GSO batch
                        // after this packet, end the GSO batch here. Ensures that fixed-size frames
                        // with heterogeneous sizes (e.g. application datagrams) won't inadvertently
                        // waste large amounts of bandwidth. The exact threshold is a bit arbitrary
                        // and might benefit from further tuning, though there's no universally
                        // optimal value.
                        //
                        // Additionally, if this datagram is a loss probe and `segment_size` is
                        // larger than `min_mtu`, then padding it to `segment_size` to continue
                        // the GSO batch would risk failure to recover from a reduction in path
                        // MTU. Loss probes are the only packets for which we might grow
                        // `buffer_capacity` by less than `segment_size`.
                        const MAX_PADDING: usize = 16;
                        let packet_len_unpadded = cmp::max(builder.min_size, buffer.len())
                            - datagram_start
                            + builder.tag_len;
                        if (packet_len_unpadded + MAX_PADDING < segment_size
                            && !pad_datagram_to_mtu)
                            || datagram_start + segment_size > buffer_capacity
                        {
                            builder_storage = Some(builder);
                            break;
                        }

                        // Pad the current datagram to GSO segment size so it can be included in the
                        // GSO batch.
                        builder.pad_to(u16::try_from(segment_size).unwrap_or(u16::MAX));
                    }

                    builder.finish_and_track(now, self, sent_frames.take(), buffer);

                    if num_datagrams == 1 {
                        // Set the segment size for this GSO batch to the size of the first UDP
                        // datagram in the batch. Larger data that cannot be fragmented
                        // (e.g. application datagrams) will be included in a future batch. When
                        // sending large enough volumes of data for GSO to be useful, we expect
                        // packet sizes to usually be consistent, e.g. populated by max-size STREAM
                        // frames or uniformly sized datagrams.
                        segment_size = buffer.len();
                        // Clip the unused capacity out of the buffer so future packets don't
                        // overrun
                        buffer_capacity = buffer.len();

                        // Check whether the data we planned to send will fit in the reduced segment
                        // size. If not, bail out and leave it for the next GSO batch so we don't
                        // end up trying to send an empty packet. We can't easily compute the right
                        // segment size before the original call to `space_can_send`, because at
                        // that time we haven't determined whether we're going to coalesce with the
                        // first datagram or potentially pad it to `min_mtu`.
                        if space_id == SpaceId::Data {
                            let frame_space_1rtt = segment_size
                                .saturating_sub(self.predict_1rtt_overhead(Some(next_number)));
                            if self.space_can_send(space_id, frame_space_1rtt).is_empty() {
                                break;
                            }
                        }
                    }
                }

                // Allocate space for another datagram
                let next_datagram_size_limit = if self.spaces[space_id].loss_probes == 0 {
                    segment_size
                } else {
                    self.spaces[space_id].loss_probes -= 1;
                    // Clamp the datagram to at most the minimum MTU to ensure that loss probes
                    // can get through and enable recovery even if the path MTU has shrank
                    // unexpectedly.
                    cmp::min(segment_size, usize::from(min_mtu))
                };
                buffer_capacity += next_datagram_size_limit;
                if buffer.capacity() < buffer_capacity {
                    // We reserve the maximum space for sending `max_datagrams` upfront
                    // to avoid any reallocations if more datagrams have to be appended later on.
                    // Benchmarks have shown shown a 5-10% throughput improvement
                    // compared to continuously resizing the datagram buffer.
                    // While this will lead to over-allocation for small transmits
                    // (e.g. purely containing ACKs), modern memory allocators
                    // (e.g. mimalloc and jemalloc) will pool certain allocation sizes
                    // and therefore this is still rather efficient.
                    buffer.reserve(max_datagrams * segment_size);
                }
                num_datagrams += 1;
                coalesce = true;
                pad_datagram = false;
                datagram_start = buffer.len();

                debug_assert_eq!(
                    datagram_start % segment_size,
                    0,
                    "datagrams in a GSO batch must be aligned to the segment size"
                );
            }

            debug_assert!(buffer_capacity - buffer.len() >= MIN_PACKET_SPACE);

            //
            // From here on, we've determined that a packet will definitely be sent.
            //

            if self.spaces[SpaceId::Initial].crypto.is_some()
                && space_id == SpaceId::Handshake
                && self.side.is_client()
            {
                // A client stops both sending and processing Initial packets when it
                // sends its first Handshake packet.
                self.discard_space(now, SpaceId::Initial);
            }
            if let Some(ref mut prev) = self.prev_crypto {
                prev.update_unacked = false;
            }

            debug_assert!(
                builder_storage.is_none() && sent_frames.is_none(),
                "Previous packet must have been finished"
            );

            let builder = PacketBuilder::new(
                now,
                space_id,
                self.rem_cids.active(),
                buffer,
                buffer_capacity,
                datagram_start,
                ack_eliciting,
                self,
            )?;
            coalesce = coalesce && !builder.short_header;

            // https://tools.ietf.org/html/draft-ietf-quic-transport-34#section-14.1
            pad_datagram |=
                space_id == SpaceId::Initial && (self.side.is_client() || ack_eliciting);

            if close {
                let max_size = builder.max_size;
                builder_storage = Some(builder);
                self.write_close(now, space_id, buffer, max_size);
                if space_id == self.highest_space {
                    // Don't send another close packet
                    self.close = false;
                    // `CONNECTION_CLOSE` is the final packet
                    break;
                }
                // Send a close frame in every possible space for robustness, per RFC9000
                // "Immediate Close during the Handshake". Don't bother trying to send anything
                // else.
                space_index += 1;
                continue;
            }

            // Send an off-path PATH_RESPONSE. Prioritized over on-path data to ensure that path
            // validation can occur while the link is saturated.
            if space_id == SpaceId::Data
                && num_datagrams == 1
                && let Some((token, remote)) = self.path_responses.pop_off_path(self.path.remote)
            {
                return Some(self.transmit_off_path_response(now, builder, token, remote, buffer));
            }

            let builder = builder_storage.insert(builder);
            let sent = self.populate_packet(
                now,
                space_id,
                buffer,
                builder.max_size,
                builder.exact_number,
            );

            // ACK-only packets should only be sent when explicitly allowed. If we write them due to
            // any other reason, there is a bug which leads to one component announcing write
            // readiness while not writing any data. This degrades performance. The condition is
            // only checked if the full MTU is available and when potentially large fixed-size
            // frames aren't queued, so that lack of space in the datagram isn't the reason for just
            // writing ACKs.
            debug_assert!(
                !(sent.is_ack_only(&self.streams)
                    && !can_send.acks
                    && can_send.other
                    && (buffer_capacity - builder.datagram_start)
                        == usize::from(self.path.current_mtu())
                    && self.datagrams.outgoing.is_empty()),
                "SendableFrames was {can_send:?}, but only ACKs have been written"
            );
            pad_datagram |= sent.requires_padding;

            if sent.largest_acked.is_some() {
                self.spaces[space_id].pending_acks.acks_sent();
                self.timers.stop(Timer::MaxAckDelay);
                self.next_bundled_ack_time = Some(now + self.next_bundled_ack_delay());
            }

            // Keep information about the packet around until it gets finalized
            sent_frames = Some(sent);

            // Don't increment space_index.
            // We stay in the current space and check if there is more data to send.
        }

        // Finish the last packet
        if let Some(mut builder) = builder_storage {
            if pad_datagram {
                builder.pad_to(min_mtu);
            }

            // If this datagram is a loss probe and `segment_size` is larger than `min_mtu`,
            // then padding it to `segment_size` would risk failure to recover from a reduction in
            // path MTU.
            // Loss probes are the only packets for which we might grow `buffer_capacity`
            // by less than `segment_size`.
            if pad_datagram_to_mtu && buffer_capacity >= datagram_start + segment_size {
                builder.pad_to(u16::try_from(segment_size).unwrap_or(u16::MAX));
            }

            builder.finish_and_track(now, self, sent_frames, buffer);
        }

        self.app_limited = buffer.is_empty() && !congestion_blocked;
        self.window_limited = window_blocked;
        if self.app_limited {
            // Neither the window, the pacer nor the amplification limit held
            // anything back: what is delivered until the packets in flight
            // are says what the application offered, not what the path
            // holds. Data a peer's flow control holds back counts as the
            // application's: the peer's reading, not the path, limits it.
            self.path.delivery.on_app_limited(self.path.in_flight.bytes);
        }

        // Send MTU probe if necessary
        if buffer.is_empty() && self.state.is_established() && self.write_mtu_probe(now, buffer) {
            num_datagrams = 1;
        }

        if buffer.is_empty() {
            return None;
        }

        self.path.total_sent = self.path.total_sent.saturating_add(buffer.len() as u64);

        self.stats
            .udp_tx
            .on_sent(num_datagrams as u64, buffer.len());

        Some(Transmit {
            destination: self.path.remote,
            size: buffer.len(),
            ecn: if self.path.sending_ecn {
                Some(EcnCodepoint::Ect0)
            } else {
                None
            },
            segment_size: if num_datagrams == 1 {
                None
            } else {
                Some(segment_size)
            },
            src_ip: self.local_ip,
        })
    }

    /// Writes this end's `CONNECTION_CLOSE` into the packet of `space_id`
    /// that may fill `buffer` to `max_size`, after the acknowledgements it
    /// owes. Outside the 1-RTT space an application's close goes as a
    /// transport close with `APPLICATION_ERROR` and no reason, and a
    /// draining connection's as `NO_ERROR` (RFC 9000 section 10.2.3).
    fn write_close(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        buffer: &mut Vec<u8>,
        max_size: usize,
    ) {
        // Encode ACKs before the ConnectionClose message, to give the receiver
        // a better approximate on what data has been processed. This is
        // especially important with ack delay, since the peer might not
        // have gotten any other ACK for the data earlier on.
        if !self.spaces[space_id].pending_acks.ranges().is_empty() {
            // Reserve room for CONNECTION_CLOSE even when an Initial token leaves
            // little space after the header.
            Self::try_populate_acks(
                now,
                self.receiving_ecn,
                &mut SentFrames::default(),
                &mut self.spaces[space_id],
                buffer,
                &mut self.stats,
                max_size.saturating_sub(frame::ConnectionClose::SIZE_BOUND),
            );
        }

        // The close always has its room: the acknowledgements above left it,
        // and a packet is begun only with room for more than a close after
        // its header (`MIN_PACKET_SPACE`; an Initial's in `PacketBuilder::new`).
        debug_assert!(buffer.len() + frame::ConnectionClose::SIZE_BOUND <= max_size);
        let max_frame_size = max_size.saturating_sub(buffer.len());
        match self.state {
            State::Closed(state::Closed { ref reason })
                if space_id == SpaceId::Data || reason.is_transport_layer() =>
            {
                reason.encode(buffer, max_frame_size);
            }
            State::Closed(_) => {
                frame::ConnectionClose {
                    error_code: TransportErrorCode::APPLICATION_ERROR,
                    frame_type: None,
                    reason: Bytes::new(),
                }
                .encode(buffer, max_frame_size);
            }
            // A close is owed only in the closing and the draining states
            // (`poll_transmit`); this is the draining one.
            _ => {
                frame::ConnectionClose {
                    error_code: TransportErrorCode::NO_ERROR,
                    frame_type: None,
                    reason: Bytes::new(),
                }
                .encode(buffer, max_frame_size);
            }
        }
    }

    /// Answers a `PATH_CHALLENGE` that came from another address than the
    /// path's: the `PATH_RESPONSE` alone in the packet `builder` began,
    /// padded to 1200 bytes and sent to `remote` (RFC 9000 section 8.2.2).
    fn transmit_off_path_response(
        &mut self,
        now: Instant,
        mut builder: PacketBuilder,
        token: u64,
        remote: SocketAddr,
        buffer: &mut Vec<u8>,
    ) -> Transmit {
        buffer.write(frame::FrameType::PATH_RESPONSE);
        buffer.write(token);
        self.stats.frame_tx.path_response += 1;
        builder.pad_to(MIN_INITIAL_SIZE);
        builder.finish_and_track(
            now,
            self,
            Some(SentFrames {
                non_retransmits: true,
                ..SentFrames::default()
            }),
            buffer,
        );
        self.stats.udp_tx.on_sent(1, buffer.len());
        Transmit {
            destination: remote,
            size: buffer.len(),
            ecn: None,
            segment_size: None,
            src_ip: self.local_ip,
        }
    }

    /// Writes into the empty `buffer` the path MTU probe that discovery
    /// asks for now, if any: a `PING` padded to the size probed (RFC 8899
    /// section 4.1). Answers whether it wrote one.
    fn write_mtu_probe(&mut self, now: Instant, buffer: &mut Vec<u8>) -> bool {
        let space_id = SpaceId::Data;
        let Some(probe_size) = self
            .path
            .mtud
            .poll_transmit(now, self.packet_number_filter.peek(&self.spaces[space_id]))
        else {
            return false;
        };

        let buffer_capacity = usize::from(probe_size);
        buffer.reserve(buffer_capacity);

        let Some(mut builder) = PacketBuilder::new(
            now,
            space_id,
            self.rem_cids.active(),
            buffer,
            buffer_capacity,
            0,
            true,
            self,
        ) else {
            return false;
        };

        // We implement MTU probes as ping packets padded up to the probe size
        buffer.write(frame::FrameType::PING);
        self.stats.frame_tx.ping += 1;

        // If supported by the peer, we want no delays to the probe's ACK
        if self.peer_supports_ack_frequency() {
            buffer.write(frame::FrameType::IMMEDIATE_ACK);
            self.stats.frame_tx.immediate_ack += 1;
        }

        builder.pad_to(probe_size);
        let sent_frames = SentFrames {
            non_retransmits: true,
            ..SentFrames::default()
        };
        builder.finish_and_track(now, self, Some(sent_frames), buffer);

        self.stats.path.sent_plpmtud_probes += 1;
        true
    }

    /// Send `PATH_CHALLENGE` for a previous path if necessary
    fn send_path_challenge(&mut self, now: Instant, buffer: &mut Vec<u8>) -> Option<Transmit> {
        let (prev_cid, prev_path) = self.prev_path.as_mut()?;
        if !prev_path.challenge_pending {
            return None;
        }
        prev_path.challenge_pending = false;
        // A challenge is owed only with the token it is to carry (`migrate`).
        let token = prev_path.challenge?;
        let destination = prev_path.remote;
        let prev_cid = *prev_cid;
        debug_assert_eq!(
            self.highest_space,
            SpaceId::Data,
            "PATH_CHALLENGE queued without 1-RTT keys"
        );
        buffer.reserve(usize::from(MIN_INITIAL_SIZE));

        let buffer_capacity = buffer.capacity();

        // Use the previous CID to avoid linking the new path with the previous path. We
        // don't bother accounting for possible retirement of that prev_cid because this is
        // sent once, immediately after migration, when the CID is known to be valid. Even
        // if a post-migration packet caused the CID to be retired, it's fair to pretend
        // this is sent first.
        let mut builder = PacketBuilder::new(
            now,
            SpaceId::Data,
            prev_cid,
            buffer,
            buffer_capacity,
            0,
            false,
            self,
        )?;
        buffer.write(frame::FrameType::PATH_CHALLENGE);
        buffer.write(token);
        self.stats.frame_tx.path_challenge += 1;

        // An endpoint MUST expand datagrams that contain a PATH_CHALLENGE frame
        // to at least the smallest allowed maximum datagram size of 1200 bytes,
        // unless the anti-amplification limit for the path does not permit
        // sending a datagram of this size
        builder.pad_to(MIN_INITIAL_SIZE);

        builder.finish_or_end(self, buffer)?;
        self.stats.udp_tx.on_sent(1, buffer.len());

        Some(Transmit {
            destination,
            size: buffer.len(),
            ecn: None,
            segment_size: None,
            src_ip: self.local_ip,
        })
    }

    /// Indicate what types of frames are ready to send for the given space
    fn space_can_send(&self, space_id: SpaceId, frame_space_1rtt: usize) -> SendableFrames {
        if self.spaces[space_id].crypto.is_none() {
            // No keys available for this space
            return SendableFrames::empty();
        }
        let mut can_send = self.spaces[space_id].can_send(&self.streams);
        if space_id == SpaceId::Data {
            can_send.other |= self.can_send_1rtt(frame_space_1rtt);
        }
        can_send
    }

    /// The delay to wait after sending an ACK before bundling the next one.
    ///
    /// This delay prevents waste of peer's resources with processing bundled
    /// ACKs unnecessarily frequently.
    ///
    /// If we receive an ack-eliciting packet while this delay is still pending,
    /// `next_bundled_ack_time` is reset to `now`, which means this delay will be ignored.
    /// So this delay only matters when we keep sending but stop receiving ack-eliciting
    /// packets for a while.
    ///
    /// This should be at least `RTT + peer's max_ack_delay`: since a bundled ACK frame rides
    /// along with an ack-eliciting frame, the packet carrying it is itself ack-eliciting.
    /// We should give the peer enough time to acknowledge it.
    /// Otherwise, we risk bundling another ACK before the peer has even had a chance
    /// to acknowledge the previous one, which is a waste of remote peer's resources.
    fn next_bundled_ack_delay(&self) -> Duration {
        self.path.rtt.get() + self.ack_frequency.peer_max_ack_delay + TIMER_GRANULARITY
    }

    /// Writes the frames owed in `space_id` into one packet, `buffer` up to
    /// `max_size`, in RFC 9000's order of what matters most: control frames
    /// first, then the path's, the handshake's, connection IDs, datagrams
    /// and stream data; answers what the packet carries.
    #[expect(
        clippy::too_many_lines,
        reason = "one frame type after another into one packet, the space borrowed throughout; \
                  split, each part would borrow the space and the statistics anew"
    )]
    fn populate_packet(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        buffer: &mut Vec<u8>,
        max_size: usize,
        number: u64,
    ) -> SentFrames {
        let mut sent = SentFrames::default();
        let space = &mut self.spaces[space_id];
        space.pending_acks.maybe_ack_non_eliciting();

        let pre_payload_len = buffer.len();

        // HANDSHAKE_DONE
        if mem::replace(&mut space.pending.handshake_done, false) {
            buffer.write(frame::FrameType::HANDSHAKE_DONE);
            sent.retransmits.get_or_create().handshake_done = true;
            // This is just a u8 counter and the frame is typically just sent once
            self.stats.frame_tx.handshake_done =
                self.stats.frame_tx.handshake_done.saturating_add(1);
        }

        // PING
        if mem::replace(&mut space.ping_pending, false) {
            buffer.write(frame::FrameType::PING);
            sent.non_retransmits = true;
            self.stats.frame_tx.ping += 1;
        }

        // IMMEDIATE_ACK
        if mem::replace(&mut space.immediate_ack_pending, false) {
            buffer.write(frame::FrameType::IMMEDIATE_ACK);
            sent.non_retransmits = true;
            self.stats.frame_tx.immediate_ack += 1;
        }

        // ACK
        if space.pending_acks.can_send() {
            Self::try_populate_acks(
                now,
                self.receiving_ecn,
                &mut sent,
                space,
                buffer,
                &mut self.stats,
                max_size,
            );
        }

        // ACK_FREQUENCY: queued only where a configuration asks for it
        // (`poll_transmit`).
        if mem::replace(&mut space.pending.ack_frequency, false)
            && let Some(config) = self.config.ack_frequency_config.as_ref()
        {
            let sequence_number = self.ack_frequency.next_sequence_number();

            // Ensure the delay is within bounds to avoid a PROTOCOL_VIOLATION error
            let max_ack_delay = self.ack_frequency.candidate_max_ack_delay(
                self.path.rtt.get(),
                config,
                &self.peer_params,
            );

            frame::AckFrequency {
                sequence: sequence_number,
                ack_eliciting_threshold: config.ack_eliciting_threshold,
                request_max_ack_delay: max_ack_delay.as_micros().try_into().unwrap_or(VarInt::MAX),
                reordering_threshold: config.reordering_threshold,
            }
            .encode(buffer);

            sent.retransmits.get_or_create().ack_frequency = true;

            self.ack_frequency.ack_frequency_sent(number, max_ack_delay);
            self.stats.frame_tx.ack_frequency += 1;
        }

        // PATH_CHALLENGE
        if buffer.len() + 9 < max_size && space_id == SpaceId::Data {
            // Transmit challenges with every outgoing frame on an unvalidated path
            if let Some(token) = self.path.challenge {
                // But only send a packet solely for that purpose at most once
                self.path.challenge_pending = false;
                sent.non_retransmits = true;
                sent.requires_padding = true;
                buffer.write(frame::FrameType::PATH_CHALLENGE);
                buffer.write(token);
                self.stats.frame_tx.path_challenge += 1;
            }
        }

        // PATH_RESPONSE
        if buffer.len() + 9 < max_size
            && space_id == SpaceId::Data
            && let Some(token) = self.path_responses.pop_on_path(self.path.remote)
        {
            sent.non_retransmits = true;
            sent.requires_padding = true;
            buffer.write(frame::FrameType::PATH_RESPONSE);
            buffer.write(token);
            self.stats.frame_tx.path_response += 1;
        }

        // CRYPTO
        while buffer.len() + frame::Crypto::SIZE_BOUND < max_size {
            let Some(mut frame) = space.pending.crypto.pop_front() else {
                break;
            };

            // Calculate the maximum amount of crypto data we can store in the buffer.
            // Since the offset is known, we can reserve the exact size required to encode it.
            // For length we reserve 2bytes which allows to encode up to 2^14,
            // which is more than what fits into normally sized QUIC frames.
            let max_crypto_data_size = max_size
                - buffer.len()
                - 1 // Frame Type
                - VarInt::encoded_size(frame.offset)
                - 2; // Maximum encoded length for frame size, given we send less than 2^14 bytes

            let len = frame
                .data
                .len()
                .min(2usize.pow(14) - 1)
                .min(max_crypto_data_size);

            let data = frame.data.split_to(len);
            let truncated = frame::Crypto {
                offset: frame.offset,
                data,
            };
            truncated.encode(buffer);
            self.stats.frame_tx.crypto += 1;
            sent.retransmits.get_or_create().crypto.push_back(truncated);
            if !frame.data.is_empty() {
                frame.offset += len as u64;
                space.pending.crypto.push_front(frame);
            }
        }

        if space_id == SpaceId::Data {
            self.streams.write_control_frames(
                buffer,
                &mut space.pending,
                &mut sent.retransmits,
                &mut self.stats.frame_tx,
                max_size,
            );
        }

        // NEW_CONNECTION_ID
        while buffer.len() + NewConnectionId::SIZE_BOUND < max_size {
            let Some(issued) = space.pending.new_cids.pop() else {
                break;
            };
            frame::NewConnectionId {
                sequence: issued.sequence,
                retire_prior_to: self.local_cid_state.retire_prior_to(),
                id: issued.id,
                reset_token: issued.reset_token,
            }
            .encode(buffer);
            sent.retransmits.get_or_create().new_cids.push(issued);
            self.stats.frame_tx.new_connection_id += 1;
        }

        // RETIRE_CONNECTION_ID
        while buffer.len() + frame::RETIRE_CONNECTION_ID_SIZE_BOUND < max_size {
            let Some(sequence) = space.pending.retire_cids.pop() else {
                break;
            };
            buffer.write(frame::FrameType::RETIRE_CONNECTION_ID);
            buffer.write_var(sequence);
            sent.retransmits.get_or_create().retire_cids.push(sequence);
            self.stats.frame_tx.retire_connection_id += 1;
        }

        // DATAGRAM
        let mut sent_datagrams = false;
        while buffer.len() + Datagram::SIZE_BOUND < max_size
            && space_id == SpaceId::Data
            && self.datagrams.write(buffer, max_size)
        {
            sent_datagrams = true;
            sent.non_retransmits = true;
            self.stats.frame_tx.datagram += 1;
        }
        if self.datagrams.send_blocked && sent_datagrams {
            self.events.push_back(Event::DatagramsUnblocked);
            self.datagrams.send_blocked = false;
        }

        // STREAM
        if space_id == SpaceId::Data {
            sent.stream_frames =
                self.streams
                    .write_stream_frames(buffer, max_size, self.config.send_fairness);
            self.stats.frame_tx.stream += sent.stream_frames.len() as u64;
        }

        // Bundle ACK with other frames when there is room for them.
        // We want to reuse encryption and underlying protocol overhead,
        // but sending multiple ACKs for a single incoming packet is a waste of peer's resources,
        // so we have next_bundled_ack_time to control when to send ACKs.
        let any_frames_sent = buffer.len() > pre_payload_len;
        if any_frames_sent
            && sent.largest_acked.is_none()
            && self.next_bundled_ack_time.is_some_and(|time| time <= now)
            && space.pending_acks.can_send_with_other_frames()
        {
            Self::try_populate_acks(
                now,
                self.receiving_ecn,
                &mut sent,
                space,
                buffer,
                &mut self.stats,
                max_size,
            );
        }

        sent
    }

    /// Tries to write pending ACKs into a buffer if there is enough space.
    ///
    /// If the ACK frame does not fit into the buffer, the ACK frame will not
    /// be sent at all.
    ///
    /// This method assumes ACKs are pending, and should only be called if
    /// `!PendingAcks::ranges().is_empty()` returns `true`.
    fn try_populate_acks(
        now: Instant,
        receiving_ecn: bool,
        sent: &mut SentFrames,
        space: &mut PacketSpace,
        buffer: &mut Vec<u8>,
        stats: &mut ConnectionStats,
        max_size: usize,
    ) {
        debug_assert!(!space.pending_acks.ranges().is_empty());

        // 0-RTT packets must never carry acks (which would have to be of handshake packets)
        debug_assert!(space.crypto.is_some(), "tried to send ACK in 0-RTT");
        let ecn = if receiving_ecn {
            Some(&space.ecn_counters)
        } else {
            None
        };

        // A delay past what a `u64` of microseconds holds -- some 584,000
        // years -- is said as the most it can be.
        let delay_micros =
            u64::try_from(space.pending_acks.ack_delay(now).as_micros()).unwrap_or(u64::MAX);

        // TODO: This should come from `TransportConfig` if that gets configurable.
        let ack_delay_exponent = TransportParameters::default().ack_delay_exponent;
        let delay = delay_micros >> ack_delay_exponent.into_inner();

        let no_acks_len = buffer.len();
        frame::Ack::encode(delay, space.pending_acks.ranges(), ecn, buffer);
        if buffer.len() > max_size {
            // The ACK frame is too large. Remove it.
            buffer.truncate(no_acks_len);
            return;
        }
        sent.largest_acked = space.pending_acks.ranges().max();
        stats.frame_tx.acks += 1;
    }

    /// Whether we have 1-RTT data to send
    ///
    /// See also `self.space(SpaceId::Data).can_send()`
    fn can_send_1rtt(&self, max_size: usize) -> bool {
        self.streams.can_send_stream_data()
            || self.path.challenge_pending
            || self
                .prev_path
                .as_ref()
                .is_some_and(|(_, previous)| previous.challenge_pending)
            || !self.path_responses.is_empty()
            || self.datagrams.outgoing.can_send_1rtt(max_size)
    }

    /// Size of non-frame data for a 1-RTT packet
    ///
    /// Quantifies space consumed by the QUIC header and AEAD tag. All other bytes in a packet are
    /// frames. Changes if the length of the remote connection ID changes, which is expected to be
    /// rare. If `number` is specified, may additionally change unpredictably due to variations in
    /// latency and packet loss.
    pub(super) fn predict_1rtt_overhead(&self, number: Option<u64>) -> usize {
        let number_len = match number {
            Some(number) => PacketNumber::new(
                number,
                self.spaces[SpaceId::Data].largest_acked_packet.unwrap_or(0),
            )
            .len(),
            // Upper bound
            None => 4,
        };

        // 1 byte for flags
        1 + self.rem_cids.active().len() + number_len + self.tag_len_1rtt()
    }

    /// The length of a 1-RTT packet's tag: the provider's, before its keys
    /// came too.
    fn tag_len_1rtt(&self) -> usize {
        self.spaces[SpaceId::Data]
            .crypto
            .as_ref()
            .map_or(atomos_cryptography::quic::TAG_LENGTH, |crypto| {
                crypto.packet.local.tag_len()
            })
    }
}

/// Minimal remaining size to allow packet coalescing, excluding cryptographic tag
///
/// This must be at least as large as the header for a well-formed empty packet to be coalesced,
/// plus some space for frames. We only care about handshake headers because short header packets
/// necessarily have smaller headers, and initial packets are only ever the first packet in a
/// datagram (because we coalesce in ascending packet space order and the only reason to split a
/// packet is when packet space changes).
const MIN_PACKET_SPACE: usize = MAX_HANDSHAKE_OR_0RTT_HEADER_SIZE + 32;

/// Largest amount of space that could be occupied by a Handshake or 0-RTT packet's header
///
/// Excludes packet-type-specific fields such as packet number or Initial token
// https://www.rfc-editor.org/rfc/rfc9000.html#name-0-rtt: flags + version + dcid len + dcid +
// scid len + scid + length + pn
const MAX_HANDSHAKE_OR_0RTT_HEADER_SIZE: usize =
    1 + 4 + 1 + MAX_CID_SIZE + 1 + MAX_CID_SIZE + VarInt::from_u32(u16::MAX as u32).size() + 4;

/// What one packet carries, kept until the packet is written whole and
/// then handed to its record of what was sent (`PacketBuilder::finish_and_track`).
#[derive(Default)]
pub(super) struct SentFrames {
    /// The frames sent again where the packet is lost.
    pub(super) retransmits: ThinRetransmits,
    /// The largest packet number the packet's acknowledgement names.
    pub(super) largest_acked: Option<u64>,
    /// The stream data the packet carries.
    pub(super) stream_frames: StreamMetaVec,
    /// Whether the packet contains non-retransmittable frames (like datagrams)
    pub(super) non_retransmits: bool,
    /// Whether the datagram is to be padded to the smallest maximum size,
    /// as a path's challenge and response ask (RFC 9000 section 8.2.1).
    pub(super) requires_padding: bool,
}

impl SentFrames {
    /// Returns whether the packet contains only ACKs
    fn is_ack_only(&self, streams: &StreamsState) -> bool {
        self.largest_acked.is_some()
            && !self.non_retransmits
            && self.stream_frames.is_empty()
            && self.retransmits.is_empty(streams)
    }
}
