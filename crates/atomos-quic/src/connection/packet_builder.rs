// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/packet_builder.rs`; without 0-RTT or
//! tracing spans, a packet whose protection cannot be laid ending its
//! connection.
//!
//! A packet as it is written: its header, its frames' room, and its
//! protection once it is whole.

use bytes::Bytes;

use super::{Connection, ConnectionSide, randomness, spaces::SentPacket, transmission::SentFrames};
use crate::{
    ConnectionId, Instant, TransportError, TransportErrorCode,
    frame::{self, Close, FrameStruct},
    packet::{FIXED_BIT, Header, InitialHeader, LongType, PacketNumber, PartialEncode, SpaceId},
};

/// A packet being written into a datagram's buffer: where it begins, the
/// room its frames have, and what its protection needs once they are in.
pub(super) struct PacketBuilder {
    /// Where in the buffer the datagram the packet is part of begins.
    pub(super) datagram_start: usize,
    /// The packet number space the packet is of.
    pub(super) space: SpaceId,
    /// The header as written, its protection still to be laid.
    pub(super) partial_encode: PartialEncode,
    /// Whether the packet elicits an acknowledgement.
    pub(super) ack_eliciting: bool,
    /// The packet's full number.
    pub(super) exact_number: u64,
    /// Whether the packet has a short header, after which nothing is
    /// coalesced.
    pub(super) short_header: bool,
    /// Smallest absolute position in the associated buffer that must be occupied by this packet's
    /// frames
    pub(super) min_size: usize,
    /// Largest absolute position in the associated buffer that may be occupied by this packet's
    /// frames
    pub(super) max_size: usize,
    /// The length of the tag the packet's protection adds.
    pub(super) tag_len: usize,
}

impl PacketBuilder {
    /// Write a new packet header to `buffer` and determine the packet's properties
    ///
    /// Marks the connection drained and returns `None` if the confidentiality limit would be
    /// violated, or an Initial token leaves insufficient space for frames.
    #[expect(
        clippy::too_many_arguments,
        reason = "a packet begins where its datagram and buffer stand, of its space and for its \
                  peer's ID, as quinn-proto began it"
    )]
    pub(super) fn new(
        now: Instant,
        space_id: SpaceId,
        dst_cid: ConnectionId,
        buffer: &mut Vec<u8>,
        buffer_capacity: usize,
        datagram_start: usize,
        ack_eliciting: bool,
        connection: &mut Connection,
    ) -> Option<Self> {
        if !Self::within_key_limits(now, space_id, connection) {
            return None;
        }
        // A space is written to only with its keys (`space_can_send`).
        let (sample_size, tag_len) = connection.spaces[space_id].crypto.as_ref().map(|crypto| {
            (
                crypto.header.local.sample_size(),
                crypto.packet.local.tag_len(),
            )
        })?;

        let version = connection.version;
        let allocated = if space_id == SpaceId::Data {
            let space = &mut connection.spaces[space_id];
            randomness(connection.packet_number_filter.allocate(space))
        } else {
            Ok(connection.spaces[space_id].get_tx_number())
        };
        // A skipped packet number is drawn from the system's random source;
        // without it the connection ends (REQ-QUIC-8).
        let exact_number = connection.or_killed(allocated)?;
        let largest_acked = connection.spaces[space_id].largest_acked_packet;
        let number = PacketNumber::new(exact_number, largest_acked.unwrap_or(0));
        let header = match space_id {
            SpaceId::Data => Header::Short {
                dst_cid,
                number,
                spin: if connection.spin_enabled {
                    connection.spin
                } else {
                    connection.rng.draw() & 1 == 1
                },
                key_phase: connection.key_phase,
            },
            SpaceId::Handshake => Header::Long {
                ty: LongType::Handshake,
                src_cid: connection.handshake_cid,
                dst_cid,
                number,
                version,
            },
            SpaceId::Initial => Header::Initial(InitialHeader {
                src_cid: connection.handshake_cid,
                dst_cid,
                token: match &connection.side {
                    ConnectionSide::Client { token, .. } => token.clone(),
                    ConnectionSide::Server { .. } => Bytes::new(),
                },
                number,
                version,
            }),
        };
        let partial_encode = header.encode(buffer);
        if connection.peer_params.grease_quic_bit && connection.rng.draw() & 1 == 1 {
            buffer[partial_encode.start] ^= FIXED_BIT;
        }

        // Each packet must be large enough for header protection sampling, i.e. the combined
        // lengths of the encoded packet number and protected payload must be at least 4 bytes
        // longer than the sample required for header protection. Further, each packet should be at
        // least tag_len + 6 bytes larger than the destination CID on incoming packets so that the
        // peer may send stateless resets that are indistinguishable from regular traffic.

        // pn_len + payload_len + tag_len >= sample_size + 4
        // payload_len >= sample_size + 4 - pn_len - tag_len
        let min_size = Ord::max(
            buffer.len() + (sample_size + 4).saturating_sub(number.len() + tag_len),
            partial_encode.start + dst_cid.len() + 6,
        );
        let max_size = buffer_capacity.saturating_sub(tag_len);
        // A peer-provided Initial token can consume the space needed after the header.
        // Leave room for both a CONNECTION_CLOSE and a CRYPTO frame with data. The
        // CRYPTO writer uses a strict `< max_size` check, hence the extra byte;
        // CONNECTION_CLOSE can exactly fill the available space.
        let required_frame_space = Ord::max(
            frame::Crypto::SIZE_BOUND + 1,
            frame::ConnectionClose::SIZE_BOUND,
        );
        if space_id == SpaceId::Initial
            && (max_size < min_size || max_size.saturating_sub(buffer.len()) < required_frame_space)
        {
            buffer.truncate(partial_encode.start);
            // Both Retry and cached address validation tokens originate from the peer.
            connection.kill(
                TransportError::PROTOCOL_VIOLATION(
                    "Initial token leaves insufficient packet space",
                )
                .into(),
            );
            return None;
        }
        debug_assert!(max_size >= min_size);

        Some(Self {
            datagram_start,
            space: space_id,
            partial_encode,
            exact_number,
            short_header: header.is_short(),
            min_size,
            max_size,
            tag_len,
            ack_eliciting,
        })
    }

    /// Keeps the packets of `space_id` within their keys' confidentiality
    /// limit (RFC 9001 section 6.6): the 1-RTT keys are updated before it;
    /// keys that are not -- a handshake space's, or 1-RTT keys whose update
    /// is held back while the last one is not done with (section 6.5) --
    /// have their connection closed gracefully at their last packet and
    /// killed beyond it, as an endpoint that cannot update must stop using
    /// the connection. Answers whether a packet may still be sent.
    fn within_key_limits(now: Instant, space_id: SpaceId, connection: &mut Connection) -> bool {
        // Initiate key update if we're approaching the confidentiality limit
        if space_id == SpaceId::Data
            && connection.spaces[space_id].sent_with_keys >= connection.key_phase_size
        {
            connection.force_key_update();
            // A key update whose keys could not be made ended the
            // connection: nothing more is sent under the old keys.
            if connection.state.is_drained() {
                return false;
            }
        }
        // Counted anew where the keys were just updated.
        let sent_with_keys = connection.spaces[space_id].sent_with_keys;
        // A space is written to only with its keys (`space_can_send`).
        let confidentiality_limit = connection.spaces[space_id]
            .crypto
            .as_ref()
            .map_or(0, |keys| keys.packet.local.confidentiality_limit());
        if sent_with_keys.saturating_add(1) == confidentiality_limit {
            // We still have time to attempt a graceful close
            connection.close_inner(
                now,
                Close::Connection(frame::ConnectionClose {
                    error_code: TransportErrorCode::AEAD_LIMIT_REACHED,
                    frame_type: None,
                    reason: Bytes::from_static(b"confidentiality limit reached"),
                }),
            );
        } else if sent_with_keys > confidentiality_limit {
            // Confidentiality limited violated and there's nothing we can do
            connection
                .kill(TransportError::AEAD_LIMIT_REACHED("confidentiality limit reached").into());
            return false;
        }
        true
    }

    /// Append the minimum amount of padding to the packet such that, after encryption, the
    /// enclosing datagram will occupy at least `min_size` bytes
    pub(super) fn pad_to(&mut self, min_size: u16) {
        // The datagram might already have a larger minimum size than the caller is requesting, if
        // e.g. we're coalescing packets and have populated more than `min_size` bytes with packets
        // already.
        self.min_size = Ord::max(
            self.min_size,
            self.datagram_start + usize::from(min_size) - self.tag_len,
        );
    }

    /// Protects the packet and records it as sent with what `sent` says it
    /// carries: in the path's bytes in flight, the space's sent packets and
    /// the timers its sending sets. A packet whose protection cannot be
    /// laid ends the connection with `INTERNAL_ERROR` (REQ-QUIC-8).
    pub(super) fn finish_and_track(
        self,
        now: Instant,
        connection: &mut Connection,
        sent: Option<SentFrames>,
        buffer: &mut Vec<u8>,
    ) {
        let ack_eliciting = self.ack_eliciting;
        let exact_number = self.exact_number;
        let space_id = self.space;
        let Some((size, padded)) = self.finish_or_end(connection, buffer) else {
            return;
        };
        let Some(sent) = sent else {
            return;
        };

        // A packet is no larger than the path's MTU, which a `u16` holds.
        let size = if padded || ack_eliciting {
            u16::try_from(size).unwrap_or(u16::MAX)
        } else {
            0
        };

        let packet = SentPacket {
            path_generation: connection.path.generation(),
            largest_acked: sent.largest_acked,
            time_sent: now,
            size,
            // The path marks it as it takes it (`PathData::sent`).
            delivery: None,
            ack_eliciting,
            retransmits: sent.retransmits,
            stream_frames: sent.stream_frames,
        };

        connection.path.sent(
            space_id,
            exact_number,
            packet,
            &mut connection.spaces[space_id],
        );
        connection.stats.path.sent_packets += 1;
        connection.reset_keep_alive(now);
        if size != 0 {
            if ack_eliciting {
                connection.spaces[space_id].time_of_last_ack_eliciting_packet = Some(now);
                if connection.permit_idle_reset {
                    connection.reset_idle_timeout(now, space_id);
                }
                connection.permit_idle_reset = false;
            }
            connection.set_loss_detection_timer(now);
            connection.path.pacing.on_transmit(size);
        }
    }

    /// Protects the packet as [`finish`](Self::finish) does; where its
    /// protection could not be laid, the connection ends with
    /// `INTERNAL_ERROR` (REQ-QUIC-8) and nothing of the packet is sent.
    pub(super) fn finish_or_end(
        self,
        connection: &mut Connection,
        buffer: &mut Vec<u8>,
    ) -> Option<(usize, bool)> {
        let finished = self.finish(connection, buffer);
        let unprotected = TransportError::INTERNAL_ERROR("a packet's protection could not be laid");
        connection.or_killed(finished.ok_or(unprotected))
    }

    /// Protects the packet; answers its length and whether it was padded,
    /// or nothing where its protection could not be laid -- as for a long
    /// header longer than its length field says (RFC 9000 section 17.2):
    /// then its bytes are taken out of `buffer` again.
    pub(super) fn finish(
        self,
        connection: &Connection,
        buffer: &mut Vec<u8>,
    ) -> Option<(usize, bool)> {
        let encode_start = self.partial_encode.start;
        let sealed = self.seal(connection, buffer);
        if sealed.is_none() {
            buffer.truncate(encode_start);
        }
        sealed
    }

    /// Pads and protects the packet under its space's keys, which it was
    /// begun with (`new`).
    fn seal(self, connection: &Connection, buffer: &mut Vec<u8>) -> Option<(usize, bool)> {
        let pad = buffer.len() < self.min_size;
        if pad {
            buffer.resize(self.min_size, 0);
        }
        let encode_start = self.partial_encode.start;
        let crypto = connection.spaces[self.space].crypto.as_ref()?;
        buffer.resize(buffer.len() + crypto.packet.local.tag_len(), 0);
        let packet_buffer = buffer.get_mut(encode_start..)?;
        let packet_key = Some((self.exact_number, &crypto.packet.local));
        let header_key = &crypto.header.local;
        let sealed = self
            .partial_encode
            .finish(packet_buffer, header_key, packet_key);
        sealed.ok()?;
        Some((buffer.len() - encode_start, pad))
    }
}
